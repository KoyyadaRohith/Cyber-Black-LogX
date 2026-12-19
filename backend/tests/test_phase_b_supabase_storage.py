"""Phase B regression tests for private Supabase Storage log and avatar workflows."""

from __future__ import annotations

from pathlib import Path
import sys

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from services.alert_service import AlertService
from services.audit_service import AuditService
from services.log_analysis_service import LogAnalysisService
from services.profile_service import ProfileService
from services.storage_service import AVATARS_BUCKET, LOG_UPLOADS_BUCKET, StorageService
from tests.test_phase07_backend import InMemoryRepository

PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
JPG_BYTES = b"\xff\xd8\xff\xe0" + b"\x00" * 32


class FakeStorageService:
    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}
        self.deleted: list[tuple[str, str]] = []

    def upload_bytes(self, bucket: str, object_path: str, raw_bytes: bytes, content_type: str = "application/octet-stream") -> str:
        self.objects[(bucket, object_path)] = raw_bytes
        return object_path

    def download_bytes(self, bucket: str, object_path: str) -> bytes | None:
        return self.objects.get((bucket, object_path))

    def delete_object(self, bucket: str, object_path: str) -> None:
        self.deleted.append((bucket, object_path))
        self.objects.pop((bucket, object_path), None)

    def create_signed_upload_url(self, bucket: str, object_path: str):
        return {
            "bucket": bucket,
            "object_path": object_path,
            "signed_url": f"https://example.supabase.co/storage/v1/upload/sign/{bucket}/{object_path}?token=abc",
            "token": "abc",
        }


def test_storage_path_ownership_and_traversal_checks():
    assert StorageService.verify_user_object_path("user-1", "user-1/file.csv") == "user-1/file.csv"
    with pytest.raises(PermissionError):
        StorageService.verify_user_object_path("user-2", "user-1/file.csv")
    with pytest.raises(ValueError):
        StorageService.verify_user_object_path("user-1", "../user-1/file.csv")


def test_supabase_storage_signed_upload_processing_download_and_delete(monkeypatch, tmp_path):
    import middleware.auth_middleware as auth_mw
    import routes.v1 as v1_routes

    repo = InMemoryRepository()
    fake_storage = FakeStorageService()
    alert_svc = AlertService(repo=repo)
    log_svc = LogAnalysisService(
        repo=repo,
        alert_service=alert_svc,
        upload_root=tmp_path / "uploads",
        storage_service=fake_storage,
        use_supabase_storage=True,
    )
    prof_svc = ProfileService(
        repo=repo,
        avatar_root=tmp_path / "avatars",
        storage_service=fake_storage,
        use_supabase_storage=True,
    )
    services = {
        "alert": alert_svc,
        "audit": AuditService(repo=repo),
        "log_analysis": log_svc,
        "profile": prof_svc,
    }
    monkeypatch.setattr(v1_routes, "_get_services", lambda: services)
    monkeypatch.setattr(
        auth_mw,
        "verify_supabase_token",
        lambda tok: {
            "user_id": "user-a" if tok == "tok-a" else "user-b",
            "email": "a@soc.local" if tok == "tok-a" else "b@soc.local",
            "role": "authenticated",
            "claims": {},
        },
    )

    app = create_app()
    client = app.test_client()
    headers_a = {"Authorization": "Bearer tok-a"}
    headers_b = {"Authorization": "Bearer tok-b"}

    # 1. Invalid extension rejected at init
    bad_init = client.post(
        "/api/v1/logs/upload/init",
        headers=headers_a,
        json={"filename": "payload.exe", "file_size_bytes": 100},
    )
    assert bad_init.status_code == 400

    # 2. Valid init returns signed upload URL
    init_resp = client.post(
        "/api/v1/logs/upload/init",
        headers=headers_a,
        json={"filename": "large_auth.csv", "file_size_bytes": 6_000_000, "mime_type": "text/csv"},
    )
    assert init_resp.status_code == 200
    init_data = init_resp.get_json()
    assert init_data["upload_mode"] == "supabase_signed_url"
    obj_path = init_data["object_path"]
    assert obj_path.startswith("user-a/")

    # Simulate direct browser PUT to signed URL
    csv_bytes = (
        b"timestamp,source_ip,destination_ip,username,event_type,status\n"
        b"2026-01-01T10:00:00Z,8.8.8.8,10.0.0.5,admin,NTLM,Fail\n"
    )
    fake_storage.objects[(LOG_UPLOADS_BUCKET, obj_path)] = csv_bytes

    # 3. Cross-user attempt to process user-a's storage object fails with 403
    cross_proc = client.post(
        "/api/v1/logs/upload",
        headers=headers_b,
        json={"storage_path": obj_path, "filename": "large_auth.csv"},
    )
    assert cross_proc.status_code == 403

    # 4. Missing file in storage fails with 404
    missing_proc = client.post(
        "/api/v1/logs/upload",
        headers=headers_a,
        json={"storage_path": "user-a/does_not_exist.csv", "filename": "does_not_exist.csv"},
    )
    assert missing_proc.status_code == 404

    # 5. Owner processes from storage -> 201 and downloads original bytes -> 200
    proc_resp = client.post(
        "/api/v1/logs/upload",
        headers=headers_a,
        json={"storage_path": obj_path, "filename": "large_auth.csv", "mime_type": "text/csv"},
    )
    assert proc_resp.status_code == 201
    job_id = proc_resp.get_json()["job"]["id"]

    dl_a = client.get(f"/api/v1/logs/jobs/{job_id}/download", headers=headers_a)
    assert dl_a.status_code == 200
    assert dl_a.data == csv_bytes
    assert client.get(f"/api/v1/logs/jobs/{job_id}/download", headers=headers_b).status_code == 404

    # 6. Deleting job removes object from Supabase Storage
    assert client.delete(f"/api/v1/logs/jobs/{job_id}", headers=headers_a).status_code == 200
    assert (LOG_UPLOADS_BUCKET, obj_path) not in fake_storage.objects

    # 7. Avatar upload, fetch, replacement, and removal in Supabase Storage
    import io

    prof_svc.get_or_create_profile("user-a", "a@soc.local")
    av1 = client.post(
        "/api/v1/profile/avatar",
        headers=headers_a,
        data={"file": (io.BytesIO(PNG_BYTES), "avatar1.png")},
        content_type="multipart/form-data",
    )
    assert av1.status_code == 200
    path1 = av1.get_json()["profile"]["avatar_path"]
    assert path1.startswith("user-a/")
    assert (AVATARS_BUCKET, path1) in fake_storage.objects

    img_resp = client.get("/api/v1/profile/avatar/image", headers=headers_a)
    assert img_resp.status_code == 200
    assert img_resp.data == PNG_BYTES

    av2 = client.post(
        "/api/v1/profile/avatar",
        headers=headers_a,
        data={"file": (io.BytesIO(JPG_BYTES), "avatar2.jpg")},
        content_type="multipart/form-data",
    )
    assert av2.status_code == 200
    path2 = av2.get_json()["profile"]["avatar_path"]
    assert path2 != path1
    assert (AVATARS_BUCKET, path1) not in fake_storage.objects
    assert (AVATARS_BUCKET, path2) in fake_storage.objects

    rem = client.delete("/api/v1/profile/avatar", headers=headers_a)
    assert rem.status_code == 200
    assert (AVATARS_BUCKET, path2) not in fake_storage.objects
