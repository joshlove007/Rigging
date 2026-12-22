// Copies a field's value to the clipboard: with the Clipboard API where the page is a secure context (https or
// localhost), otherwise by selecting the field and copying the selection, since Rigging on a plain-HTTP LAN address
// has no Clipboard API. Returns whether it worked. Imported as a module: no inline script, so the CSP stays strict.
export async function copyField(field) {
  try {
    if (window.isSecureContext && navigator.clipboard) {
      await navigator.clipboard.writeText(field.value);
      return true;
    }
  } catch {
    // Fall back to the selection below.
  }

  field.focus();
  field.select();
  try {
    return document.execCommand("copy");
  } catch {
    return false;
  }
}
