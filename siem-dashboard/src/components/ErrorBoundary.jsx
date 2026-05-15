import { Component } from 'react';

export default class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, error };
  }

  componentDidCatch(error, info) {
    console.error('UI crashed:', error, info);
  }

  render() {
    if (!this.state.hasError) return this.props.children;

    return (
      <div style={{ padding: 24, maxWidth: 820, margin: '40px auto' }}>
        <h2 style={{ marginBottom: 8 }}>Something went wrong</h2>
        <p style={{ marginTop: 0, opacity: 0.8 }}>
          The UI hit an unexpected error. If this happened after a hot-reload, do a full page refresh.
        </p>
        <pre style={{ whiteSpace: 'pre-wrap', background: '#111827', color: '#e5e7eb', padding: 12, borderRadius: 8 }}>
          {String(this.state.error?.message ?? this.state.error ?? 'Unknown error')}
        </pre>
        <button
          onClick={() => window.location.reload()}
          style={{ marginTop: 12, padding: '10px 12px', borderRadius: 10, border: '1px solid #e5e7eb' }}
        >
          Reload
        </button>
      </div>
    );
  }
}

