// Copy buttons
for (const box of document.querySelectorAll(".cmd")) {
  const b = document.createElement("button");
  b.type = "button";
  b.textContent = "Copy";
  b.onclick = async () => {
    try { await navigator.clipboard.writeText(box.querySelector("code").textContent); b.textContent = "Copied"; }
    catch { b.textContent = "Select it"; }
    setTimeout(() => (b.textContent = "Copy"), 1500);
  };
  box.append(b);
}

if (matchMedia("(prefers-reduced-motion: no-preference)").matches) {
  // The ferret's eyes follow the mouse
  const ferret = document.querySelector(".ferret");
  const pupils = ferret.querySelector(".pupils");
  addEventListener("pointermove", (e) => {
    if (e.pointerType !== "mouse") return;
    const r = ferret.getBoundingClientRect();
    if (r.bottom < 0) return;
    const a = Math.atan2(e.clientY - (r.top + r.height * 0.65), e.clientX - (r.left + r.width / 2));
    pupils.style.transform = `translate(${Math.cos(a) * 1.5}px, ${Math.sin(a) * 1.5 - 1.2}px)`;
  }, { passive: true });

  // The tunnel is dug while the page is scrolled
  const burrow = document.querySelector(".burrow");
  const dig = burrow.querySelector(".dig");
  const NS = "http://www.w3.org/2000/svg";
  const tunnels = [...dig.querySelectorAll("svg")].map((svg) => {
    const path = svg.querySelector("path");
    const head = document.createElementNS(NS, "image");
    head.setAttribute("href", "site/digger.svg");
    head.setAttribute("width", 56);
    head.setAttribute("height", 56);
    head.setAttribute("class", "digger");
    svg.append(head);
    return { svg, path, head, shape: path.getAttribute("d") };
  });
  let active, start, total, now = null, frame = 0;

  // The drawing is stretched to 100 x 100 units; real pixels are needed to measure length.
  function measure() {
    const { width, height } = dig.getBoundingClientRect();
    active = tunnels.find((t) => getComputedStyle(t.svg).display !== "none");
    let n = 0;
    active.path.setAttribute("d", active.shape.replace(/-?\d+(\.\d+)?/g, (v) => (v * (n++ % 2 ? height : width)) / 100));
    active.svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    total = active.path.getTotalLength();
    const ground = burrow.getBoundingClientRect().top - dig.getBoundingClientRect().top;
    for (start = 0; start < total && active.path.getPointAtLength(start).y < ground; ) start += 8;
    active.path.style.strokeDasharray = `${total} ${total}`;
    tick();
  }
  function draw() {
    frame = 0;
    const r = burrow.getBoundingClientRect();
    const goal = Math.min(1, Math.max(0, (innerHeight * 0.8 - r.top) / r.height));
    now = now === null ? goal : now + (goal - now) * 0.14;
    if (Math.abs(goal - now) < 0.0005) now = goal;
    const at = start + (total - start) * now;
    active.path.style.strokeDashoffset = total - at;
    const p = active.path.getPointAtLength(at);
    active.head.setAttribute("x", p.x - 28);
    active.head.setAttribute("y", p.y - 28);
    active.head.style.opacity = Math.min(1, Math.max(0, (at - start - 50) / 40)); // not on top of the big one
    if (now !== goal) tick();
  }
  const tick = () => { frame ||= requestAnimationFrame(draw); };
  dig.classList.add("digging");
  new ResizeObserver(measure).observe(dig);
  addEventListener("scroll", tick, { passive: true });
}
