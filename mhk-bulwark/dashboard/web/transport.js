const headers = (method, csrf, filename) => {
  const value = { Accept: 'application/json' };
  if (method !== 'GET') { value['X-Bulwark-CSRF'] = csrf || ''; }
  if (filename) value['X-Bulwark-Filename'] = filename;
  return value;
};
window.bulwarkFetch = async (method, path, body, bytes, filename, csrf) => {
  const requestHeaders = headers(method, csrf, filename);
  if (body) requestHeaders['Content-Type'] = 'application/json';
  if (bytes) requestHeaders['Content-Type'] = 'application/octet-stream';
  const response = await fetch(path, { method, credentials: 'same-origin', headers: requestHeaders, body: bytes || body || undefined });
  let value;
  try { value = await response.json(); } catch (_) { value = { error: { code: 'invalid_response', message: 'The server returned an unreadable response.' } }; }
  return { status: response.status, body: value };
};
window.bulwarkBootstrap = async secret => {
  const response = await fetch('/api/v1/bootstrap', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify({ secret }) });
  const value = await response.json();
  if (!response.ok) throw new Error(value?.error?.message || 'Bootstrap failed.');
  return value;
};
let pendingUpload = null;
window.bulwarkReleaseUpload = () => { pendingUpload = null; };
window.bulwarkUpload = (csrf, selectedJson) => new Promise((resolve, reject) => {
  if (selectedJson == null) {
    pendingUpload = null;
    const input = document.createElement('input');
    input.type = 'file';
    input.onchange = async () => {
      const file = input.files?.[0];
      if (!file) { resolve({ cancelled: true, status: 0, body: {} }); return; }
      pendingUpload = file;
      try { resolve(await sendPending(file, csrf, null)); }
      catch (error) { pendingUpload = null; reject(error); }
    };
    input.click();
    return;
  }
  if (!pendingUpload) {
    resolve({ status: 409, body: { error: { code: 'upload_expired', message: 'The selected upload is no longer available.' } } });
    return;
  }
  resolve(sendPending(pendingUpload, csrf, selectedJson).catch(error => {
    pendingUpload = null;
    reject(error);
  }));
});
async function sendPending(file, csrf, selectedJson) {
  const requestHeaders = {
    Accept: 'application/json',
    'Content-Type': 'application/octet-stream',
    'X-Bulwark-CSRF': csrf || '',
    'X-Bulwark-Filename': file.name,
  };
  if (selectedJson != null) {
    const encoded = btoa(unescape(encodeURIComponent(selectedJson)))
      .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    requestHeaders['X-Bulwark-Selected-APKs'] = encoded;
  }
  const response = await fetch('/api/v1/artifacts', {
    method: 'POST', credentials: 'same-origin', headers: requestHeaders, body: file,
  });
  let value;
  try { value = await response.json(); }
  catch (_) { value = { error: { code: 'invalid_response', message: 'The server returned an unreadable response.' } }; }
  if (!(response.status === 422 && value?.error?.code === 'apk_selection_required')) pendingUpload = null;
  return { status: response.status, body: value };
}
window.bulwarkEraseFragment = () => history.replaceState(null, '', location.pathname + location.search);
window.bulwarkDownload = (filename, content) => {
  const url = URL.createObjectURL(new Blob([content], { type: 'application/json' }));
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 0);
};
