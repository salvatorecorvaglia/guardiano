const FOCUSABLE = [
  "a[href]", "button:not([disabled])", "input:not([disabled]):not([type=hidden])",
  "select:not([disabled])", "textarea:not([disabled])", "[tabindex]",
].join(",");

export function manageDialogFocus(dialog: HTMLElement, onClose: () => void, initial?: HTMLElement | null) {
  const opener = document.activeElement;
  const focusable = () => [...dialog.querySelectorAll<HTMLElement>(FOCUSABLE)].filter(
    (element) => element.tabIndex >= 0 && !element.closest("[hidden], [inert]") &&
      getComputedStyle(element).visibility !== "hidden" && getComputedStyle(element).display !== "none",
  );

  function onKey(event: KeyboardEvent) {
    if (event.defaultPrevented) return;
    if (event.key === "Escape") {
      event.preventDefault();
      onClose();
    } else if (event.key === "Tab") {
      const nodes = focusable();
      const first = nodes[0], last = nodes.at(-1);
      const outside = !dialog.contains(document.activeElement);
      if (outside || (event.shiftKey ? document.activeElement === first : document.activeElement === last)) {
        event.preventDefault();
        (event.shiftKey ? last : first)?.focus();
      }
    }
  }

  document.addEventListener("keydown", onKey);
  (initial ?? focusable()[0])?.focus();
  return () => {
    document.removeEventListener("keydown", onKey);
    if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
  };
}
