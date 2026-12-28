const preview = document.querySelector("#preview");
const shot = preview.querySelector("img");
const modal = document.querySelector("dialog.lightbox");
const enlarged = modal.querySelector("img");
const views = document.querySelectorAll("[data-view]");
const descriptions = {
  overview: shot.alt,
  findings: "Findings filtered by severity, risk priority, and status",
  assets: "Asset inventory with owners, severity counts, and risk scores",
};

for (const view of Object.keys(descriptions)) {
  const image = new Image();
  image.src = `../images/${view}.png`;
}

for (const button of views) {
  button.addEventListener("click", () => {
    const view = button.dataset.view;
    const path = `../images/${view}.png`;
    for (const item of views)
      item.setAttribute("aria-pressed", String(item === button));
    preview.href = path;
    shot.src = path;
    shot.alt = descriptions[view];
  });
}

function enlarge(event) {
  event.preventDefault();
  enlarged.src = shot.src;
  enlarged.alt = shot.alt;
  modal.showModal();
  enlarged.parentElement.scrollTo(0, 0);
}
document.querySelector("#expand").addEventListener("click", enlarge);
preview.addEventListener("click", enlarge);
modal.querySelector("button").addEventListener("click", () => modal.close());
modal.addEventListener("click", (event) => {
  if (event.target === modal) modal.close();
});

const copy = document.querySelector("#copy");
const label = copy.innerHTML;
let reset;
copy.addEventListener("click", async () => {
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
});
