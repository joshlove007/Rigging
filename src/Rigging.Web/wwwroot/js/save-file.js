// Saves bytes Rigging sends over the circuit as a file. Imported as a module: no inline script, so the CSP stays strict.
export async function saveFile(name, stream) {
  const url = URL.createObjectURL(new Blob([await stream.arrayBuffer()], { type: "application/octet-stream" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  document.body.appendChild(link);
  link.click();
  link.remove();
  // Not at once: the browser may still be reading it.
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}
