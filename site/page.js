const menu = document.querySelector("#menu");
const links = document.querySelector("#links");
function toggleMenu(open) {
  links.classList.toggle("open", open);
  menu.setAttribute("aria-expanded", open);
}
menu.onclick = () => toggleMenu(!links.classList.contains("open"));
links.onclick = () => toggleMenu(false);
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && links.classList.contains("open")) {
    toggleMenu(false);
    menu.focus();
  }
});

const preview = document.querySelector("#preview");
const shot = preview.querySelector("img");
const descriptions = {
  dashboard: shot.alt,
  findings: "Findings filtered by severity, risk priority, and status",
  assets: "Asset inventory with owners, severity counts, and risk scores",
};
const views = document.querySelectorAll("[data-view]");
views.forEach((button) => {
  button.onclick = () => {
    const view = button.dataset.view;
    views.forEach((item) => item.setAttribute("aria-pressed", item === button));
    preview.href = shot.src = "../images/" + view + ".png";
    shot.alt = descriptions[view];
  };
});

const modal = document.querySelector("dialog");
function enlarge(event) {
  event.preventDefault();
  const image = modal.querySelector("img");
  image.src = shot.src;
  image.alt = shot.alt;
  modal.showModal();
  image.parentElement.scrollTo(0, 0);
}
document.querySelector("#expand").onclick = preview.onclick = enlarge;
modal.querySelector("button").onclick = () => modal.close();
modal.onclick = (event) => {
  if (event.target === modal) modal.close();
};

const copy = document.querySelector("#copy");
const label = copy.innerHTML;
let reset;
copy.onclick = async () => {
  const commands = document.querySelector("pre code");
  try {
    await navigator.clipboard.writeText(commands.textContent);
    copy.textContent = "Copied!";
  } catch {
    window.getSelection().selectAllChildren(commands);
    copy.textContent = "Selected";
  }
  clearTimeout(reset);
  reset = setTimeout(() => {
    copy.innerHTML = label;
  }, 2200);
};

// Draw a deterministic field of blue points along two rolling surfaces.
const canvas = document.querySelector("canvas");
function landscape() {
  const w = canvas.clientWidth;
  const h = canvas.clientHeight;
  const scale = Math.min(devicePixelRatio, 2);
  canvas.width = w * scale;
  canvas.height = h * scale;
  const ctx = canvas.getContext("2d");
  ctx.scale(scale, scale);
  let seed = 43;
  const random = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  ctx.fillStyle = "#70aeff";
  for (let i = 0; i < w * 0.55; i++) {
    const x = random() * w;
    const size = 0.5 + random() ** 4 * 1.8;
    ctx.globalAlpha = random() * Math.abs(x / w - 0.5) * 1.6;
    ctx.fillRect(x, random() * h, size, size);
  }
  for (const side of [-1, 1]) {
    const width = Math.min(w * 0.47, 860);
    for (let row = 0; row < 78; row++) {
      const t = row / 78;
      ctx.fillStyle = row < 12 ? "#62b8ff" : "#3286ff";
      for (let x = 0; x < width; x += 4) {
        const u = x / width;
        const y =
          h -
          290 +
          (w < 700 ? 0.53 : 1) *
            (-168 +
              u * 245 +
              t * 285 -
              68 * Math.sin(7 * u + 4 * t + side * 0.65) +
              24 * Math.sin(11 * u - 5 * t));
        ctx.globalAlpha =
          (1 - u ** 1.5) * (0.2 + 0.75 * (1 - t) ** 3) * (w < 700 ? 0.48 : 1);
        const size = 1.3 + 0.7 * Math.cos(t * 9);
        ctx.fillRect(side < 0 ? x : w - x, y, size, size);
      }
    }
  }
}
new ResizeObserver(landscape).observe(canvas);
