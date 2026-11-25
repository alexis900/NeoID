/**
 * Product mark and wordmark.
 *
 * `markSrc` and `productName` are the seam for a future admin-configurable
 * brand: today they default to the built-in NeoID identity.
 */
export function Brand({
  markSrc,
  productName = 'NeoID',
}: {
  markSrc?: string;
  productName?: string;
}) {
  return (
    <div className="neo-brand">
      {markSrc ? (
        <img className="neo-brand__mark" src={markSrc} alt="" width={48} height={48} />
      ) : (
        <svg
          className="neo-brand__mark"
          viewBox="0 0 64 64"
          width={48}
          height={48}
          role="img"
          aria-label={productName}
        >
          <rect width="64" height="64" rx="16" fill="var(--neo-color-accent)" />
          <path
            d="M32 11 50 18v13c0 11-7.5 19.5-18 23-10.5-3.5-18-12-18-23V18l18-7Z"
            fill="none"
            stroke="var(--neo-color-accent-contrast)"
            strokeWidth="4.5"
            strokeLinejoin="round"
          />
          <circle cx="32" cy="29" r="5.5" fill="var(--neo-color-accent-contrast)" />
          <path d="M32 33.5 28.5 45h7L32 33.5Z" fill="var(--neo-color-accent-contrast)" />
        </svg>
      )}
      <span className="neo-brand__word" aria-label={productName}>
        {productName.slice(0, -2)}
        <span className="neo-brand__accent">{productName.slice(-2)}</span>
      </span>
    </div>
  );
}
