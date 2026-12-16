import "@testing-library/jest-dom";

// Polyfill HTMLDialogElement methods for jsdom unit tests
if (typeof HTMLDialogElement !== "undefined") {
  HTMLDialogElement.prototype.showModal ??= function showModal() {
    this.setAttribute("open", "");
  };
  HTMLDialogElement.prototype.show ??= function show() {
    this.setAttribute("open", "");
  };
  HTMLDialogElement.prototype.close ??= function close(returnValue?: string) {
    this.removeAttribute("open");
    if (returnValue !== undefined) {
      this.returnValue = returnValue;
    }
    this.dispatchEvent(new Event("close"));
  };
}
