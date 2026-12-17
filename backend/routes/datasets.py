"""Optional Phase 02 dataset inspection API blueprint.

All paths are strictly confined to the configured dataset/ directory.
Long-running full dataset scans are intentionally disallowed inside HTTP
requests; use the CLI scripts in scripts/ for full inspections.
"""

from flask import Blueprint, jsonify, request
from middleware.auth_middleware import require_auth, require_role
from services.dataset_inspection.dataset_inventory import (
    collect_dataset_inventory,
    get_dataset_root,
)

datasets_bp = Blueprint("datasets", __name__, url_prefix="/api/datasets")


def _dataset_error(error: str, message: str, status_code: int):
    return (
        jsonify(
            {
                "error": error,
                "message": message,
                "detail": message,
                "status_code": status_code,
            }
        ),
        status_code,
    )


@datasets_bp.get("/status")
@require_auth
def datasets_status():
    """Return high-level dataset availability status."""
    inv = collect_dataset_inventory()
    return (
        jsonify(
            {
                "lanl_available": inv["lanl"]["available_count"],
                "lanl_expected": inv["lanl"]["expected_count"],
                "socbed_files_discovered": inv["socbed"]["available_count"],
                "cli_required_for_full_scan": True,
            }
        ),
        200,
    )


@datasets_bp.get("/inventory")
@require_auth
def datasets_inventory():
    """Return detailed dataset inventory metadata."""
    inv = collect_dataset_inventory()
    return jsonify(inv), 200


@datasets_bp.get("/reports")
@require_auth
def datasets_reports():
    """List generated dataset inspection reports inside dataset/reports/."""
    dataset_root = get_dataset_root().resolve()
    reports_dir = (dataset_root / "reports").resolve()
    if dataset_root not in reports_dir.parents and reports_dir != dataset_root:
        return _dataset_error("Bad Request", "Invalid reports directory path.", 400)
    reports = []
    if reports_dir.exists():
        for p in sorted(reports_dir.glob("*.md")):
            resolved_file = p.resolve()
            if reports_dir not in resolved_file.parents:
                continue
            reports.append(
                {
                    "name": p.name,
                    "size_bytes": p.stat().st_size,
                }
            )
    return jsonify({"reports_directory": "dataset/reports", "reports": reports}), 200


@datasets_bp.post("/inspect")
@require_role("admin")
def datasets_inspect():
    """Validate inspection request; defer long-running scans to CLI."""
    if request.data and request.get_json(silent=True) is None:
        return _dataset_error("Bad Request", "Request body must be valid JSON.", 400)
    payload = request.get_json(silent=True)
    if payload is None:
        payload = {}
    if not isinstance(payload, dict):
        return _dataset_error("Bad Request", "Request body must be a JSON object.", 400)

    dataset = payload.get("dataset", "both")
    mode = payload.get("mode", "inventory")

    if dataset not in ("lanl", "socbed", "both"):
        return _dataset_error(
            "Bad Request",
            "dataset must be one of: lanl, socbed, both.",
            400,
        )

    if mode == "full":
        return _dataset_error(
            "Not Implemented",
            (
                "Full dataset scans are not executed inside HTTP requests in Phase 02. "
                "Run `python scripts/inspect_datasets.py --mode full` instead."
            ),
            501,
        )

    inv = collect_dataset_inventory()
    return jsonify({"mode": "inventory", "dataset": dataset, "inventory": inv}), 200
