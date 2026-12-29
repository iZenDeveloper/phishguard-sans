/** True if the font puts a badge on the link. Badges add width, so the rules live only in the font. */
export async function fontMarks(url) {
  await document.fonts.load('16px "PhishGuard Sans"');
  const width = (features) => {
    const span = document.createElement("span");
    span.style.cssText = `position:absolute;visibility:hidden;white-space:nowrap;font:16px "PhishGuard Sans";font-feature-settings:${features}`;
    span.textContent = url.href.replace(/^http:/, "https:"); // plain http alone is not a scam sign
    document.body.append(span);
    const w = span.getBoundingClientRect().width;
    span.remove();
    return w;
  };
  return width('"calt" 1, "ss02" 1') - width('"calt" 1') > 1;
}
