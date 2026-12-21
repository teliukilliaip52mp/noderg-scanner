export function Brand({ compact = false }: { compact?: boolean }) {
  return (
    <span
      className={'nrg-brand' + (compact ? ' compact' : '')}
      aria-label="NodeRG scanner"
    >
      <span className="nrg-wordmark" aria-hidden="true">
        <span>N</span>
        <small className="nrg-connector">
          <span>o</span>
          <span>d</span>
          <span>e</span>
        </small>
        <span>RG</span>
      </span>
      <span className="nrg-descriptor" aria-hidden="true">
        scanner<span>CODE & DEPENDENCY SECURITY</span>
      </span>
    </span>
  );
}
