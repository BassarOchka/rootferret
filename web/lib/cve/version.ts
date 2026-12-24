// Version ordering for Arch packages. Every other distro is compared
// server-side by OSV, which implements dpkg/rpm/apk ordering itself.

/**
 * Arch's vercmp (epoch:pkgver-pkgrel), following the same alnum-run
 * comparison libalpm uses (itself derived from rpmvercmp). Simplifications
 * vs. the real implementation are documented inline; when in doubt the
 * caller should treat an "equal-ish" result as needing manual review.
 */
export function compareArchVersions(a: string, b: string): number {
  const [epochA, pkgverA, relA] = splitArch(a);
  const [epochB, pkgverB, relB] = splitArch(b);
  if (epochA !== epochB) return epochA < epochB ? -1 : 1;
  const p = compareArchSegment(pkgverA, pkgverB);
  if (p !== 0) return p;
  if (relA === null || relB === null) return 0; // no pkgrel on one side: don't guess
  return compareArchSegment(relA, relB);
}

function splitArch(v: string): [number, string, string | null] {
  let epoch = 0;
  let rest = v;
  const colon = v.indexOf(":");
  if (colon >= 0) {
    epoch = parseInt(v.slice(0, colon), 10) || 0;
    rest = v.slice(colon + 1);
  }
  const dash = rest.lastIndexOf("-");
  if (dash >= 0) return [epoch, rest.slice(0, dash), rest.slice(dash + 1)];
  return [epoch, rest, null];
}

/** Good enough to order the fixed versions of one package. */
export const compareLoose = (a: string, b: string): number => compareArchVersions(a.replace(/^v/, ""), b.replace(/^v/, ""));

function compareArchSegment(a: string, b: string): number {
  const ta = tokenizeAlnum(a);
  const tb = tokenizeAlnum(b);
  const len = Math.max(ta.length, tb.length);
  for (let k = 0; k < len; k++) {
    if (k >= ta.length) return isNumericToken(tb[k]) ? -1 : 1; // shorter + remaining numeric = older
    if (k >= tb.length) return isNumericToken(ta[k]) ? 1 : -1;
    const x = ta[k], y = tb[k];
    const xNum = isNumericToken(x), yNum = isNumericToken(y);
    if (xNum && yNum) {
      const nx = parseInt(x, 10), ny = parseInt(y, 10);
      if (nx !== ny) return nx < ny ? -1 : 1;
    } else if (!xNum && !yNum) {
      if (x !== y) return x < y ? -1 : 1;
    } else {
      // numeric segment beats alphabetic segment at the same position
      return xNum ? 1 : -1;
    }
  }
  return 0;
}

function tokenizeAlnum(s: string): string[] {
  return s.match(/[0-9]+|[a-zA-Z]+/g) ?? [];
}
function isNumericToken(t: string | undefined): boolean {
  return !!t && /^[0-9]+$/.test(t);
}
