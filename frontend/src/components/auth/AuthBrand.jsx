import { Link } from 'react-router-dom';
import brandLogo from '../../assets/cyber-black-logx-logo.png';

function AuthBrand() {
  return (
    <div className="d-flex justify-content-center mb-2">
      <Link
        to="/"
        className="d-inline-flex align-items-center text-decoration-none"
        aria-label="Cyber Black LogX Home"
      >
        <img
          src={brandLogo}
          width={941}
          height={307}
          alt="Cyber Black LogX"
          style={{ height: '64px', width: 'auto', objectFit: 'contain' }}
        />
      </Link>
    </div>
  );
}

export default AuthBrand;
