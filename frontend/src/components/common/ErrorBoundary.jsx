import { Component } from 'react';

class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false };
  }

  static getDerivedStateFromError() {
    return { hasError: true };
  }

  componentDidCatch() {
    // Error is intentionally handled gracefully without exposing stack traces in the UI.
  }

  handleReload = () => {
    this.setState({ hasError: false });
    window.location.reload();
  };

  render() {
    if (this.state.hasError) {
      return (
        <div className="container py-5">
          <div className="cbl-dash-card mx-auto text-center" style={{ maxWidth: '520px' }}>
            <h1 className="h5 fw-bold mb-2">Something went wrong</h1>
            <p className="text-secondary small mb-3">
              An unexpected display error occurred while rendering this view. Reload the page to
              continue working safely.
            </p>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={this.handleReload}
            >
              Reload Page
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

export default ErrorBoundary;
