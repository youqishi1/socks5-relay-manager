'use strict';

const search = document.querySelector('#search');
const unassigned = document.querySelector('#unassigned');
const liteOnly = document.querySelector('#lite-only');
const selectVisible = document.querySelector('#select-visible');
const idleOnly = document.querySelector('#idle-only');
const filterEmpty = document.querySelector('#filter-empty');
const relayCount = document.querySelector('#relay-count');
const copyList = document.querySelector('#copy-list');
const detectMissing = document.querySelector('#detect-missing');
const detectStatus = document.querySelector('#detect-status');
const relayTable = document.querySelector('#relay-rows');
const relayRows = Array.from(document.querySelectorAll('#relay-rows tr'));
const detectButtons = Array.from(document.querySelectorAll('[data-detect]'));
const batchDelete = document.querySelector('#batch-delete');
const deleteControls = document.querySelector('#delete-controls');
const deleteChecks = Array.from(document.querySelectorAll('[data-delete-node]'));
let detecting = false;

function missingRows() {
  return relayRows.filter((row) => !row.hidden && row.dataset.exitReady !== 'yes' && row.querySelector('[data-detect]'));
}

function updateDetectControls() {
  detectButtons.forEach((button) => { button.disabled = detecting; });
  if (detectMissing) detectMissing.disabled = detecting || missingRows().length === 0;
}

function applyFilters() {
  const query = search.value.trim().toLowerCase();
  relayRows.forEach((row) => {
    const hasNote = !row.querySelector('[data-node-note]').hidden;
    row.hidden = (liteOnly.checked && row.dataset.mode !== 'lite') || (unassigned.checked && hasNote) || (idleOnly?.checked && row.dataset.idle !== 'yes') ||
      (query && !row.textContent.toLowerCase().includes(query));
  });
  const visible = relayRows.filter((row) => !row.hidden);
  filterEmpty.hidden = visible.length > 0;
  relayCount.textContent = (visible.length === relayRows.length ? visible.length :
    visible.length + ' / ' + relayRows.length) + ' 条中转';
  if (copyList) copyList.disabled = !visible.some((row) => row.querySelector('[data-share]'));
  updateDeleteSelection();
  updateDetectControls();
}

function updateDeleteSelection() {
  if (!deleteControls) return;
  const selected = [];
  deleteChecks.forEach((check) => {
    if (check.closest('tr').hidden) check.checked = false;
    if (check.checked) selected.push(check.value);
  });
  deleteControls.elements.ports.value = selected.join(',');
  document.querySelector('#delete-count').textContent = '已选 ' + selected.length + ' 条';
  const checked = deleteChecks.filter((check) => check.checked).map((check) => check.closest('tr').dataset);
  const visible = deleteChecks.filter((check) => !check.closest('tr').hidden);
  selectVisible.disabled = !visible.length;
  selectVisible.textContent = selected.length && visible.length === selected.length ? '取消全选' : '全选当前';
  const allowed = {
    delete: true,
    anytls: checked.every(({ protocol }) => protocol === 'compat'),
    lite: checked.every(({ mode }) => mode === 'shared' || mode === 'independent'),
    revert: checked.every(({ mode }) => mode === 'lite'),
    pause: checked.every(({ toggle }) => toggle === 'pause'),
    resume: checked.every(({ toggle }) => toggle === 'resume'),
  };
  deleteControls.querySelectorAll('button[type=submit]').forEach((button) => {
    const action = button.getAttribute('formaction').slice(1);
    button.disabled = !selected.length || !allowed[action];
  });
}

if (batchDelete) {
  function toggleSelection(open) {
    batchDelete.setAttribute('aria-expanded', String(open));
    deleteControls.hidden = !open;
    deleteChecks.forEach((check) => {
      check.closest('label').hidden = !open;
      if (!open) check.checked = false;
    });
    updateDeleteSelection();
  }
  selectVisible.addEventListener('click', () => {
    const visible = deleteChecks.filter((check) => !check.closest('tr').hidden);
    const select = visible.some((check) => !check.checked);
    visible.forEach((check) => { check.checked = select; });
    updateDeleteSelection();
  });
  batchDelete.hidden = false;
  batchDelete.addEventListener('click', () => toggleSelection(deleteControls.hidden));
  document.querySelector('#cancel-selection').addEventListener('click', () => {
    toggleSelection(false);
    batchDelete.focus();
  });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && !deleteControls.hidden) {
      toggleSelection(false);
      batchDelete.focus();
    }
  });
  deleteChecks.forEach((check) => check.addEventListener('change', updateDeleteSelection));
}

if (search) {
  unassigned.closest('label').hidden = false;
  search.addEventListener('input', applyFilters);
  unassigned.addEventListener('change', applyFilters);
  liteOnly.closest('label').hidden = false;
  liteOnly.addEventListener('change', applyFilters);
  if (idleOnly) {
    idleOnly.closest('label').hidden = false;
    idleOnly.addEventListener('change', applyFilters);
  }
  applyFilters();
}

function reportDetection(message) {
  detectStatus.textContent = message;
  detectStatus.hidden = false;
}

async function postJson(path, fields, failure) {
  const response = await fetch(path, {
    method: 'POST',
    headers: {Accept: 'application/json'},
    body: fields
  }).catch(() => { throw new Error('连接后台失败，请稍后重试。'); });
  const result = await response.json().catch(() => { throw new Error('后台响应异常，请刷新页面再试。'); });
  if (!response.ok) throw new Error(result.error || failure);
  return result;
}

function updateRowLinks(row, links) {
  row.querySelectorAll('[data-share-kind]').forEach((copy) => {
    const value = links[copy.dataset.shareKind];
    if (value) copy.dataset.share = value;
  });
}

async function checkExit(row) {
  const button = row.querySelector('[data-detect]');
  button.textContent = '检测中';
  try {
    const result = await postJson(button.dataset.detect,
      new URLSearchParams({csrf: relayTable.dataset.csrf}), '出口检测未完成。');
    row.querySelector('[data-exit-result]').textContent = result.text;
    row.dataset.exitReady = result.ok ? 'yes' : 'no';
    updateRowLinks(row, result.links);
    return result.ok;
  } finally {
    button.textContent = '检测';
  }
}

async function runDetection(rows) {
  if (detecting || !rows.length) return;
  detecting = true;
  updateDetectControls();
  let success = 0;
  let failed = 0;
  try {
    for (const [index, row] of rows.entries()) {
      reportDetection('正在检测出口 ' + (index + 1) + ' / ' + rows.length + '。');
      if (await checkExit(row)) success++;
      else failed++;
    }
    reportDetection('检测完成，成功 ' + success + ' 条，失败 ' + failed + ' 条。');
  } catch (error) {
    reportDetection(error.message || '检测未完成，请稍后重试。');
  } finally {
    detecting = false;
    applyFilters();
  }
}

if (detectMissing) detectMissing.addEventListener('click', () => runDetection(missingRows()));
detectButtons.forEach((button) => {
  button.addEventListener('click', () => runDetection([button.closest('tr')]));
});
updateDetectControls();

document.querySelectorAll('form[data-note]').forEach((form) => {
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = form.querySelector('button[type=submit]');
    if (button.disabled) return;
    const row = form.closest('tr');
    const status = row.querySelector('[data-note-status]');
    const editor = form.closest('details');
    button.disabled = true;
    status.hidden = true;
    try {
      const result = await postJson(form.action, new URLSearchParams(new FormData(form)), '备注保存未完成。');
      const display = row.querySelector('[data-node-note]');
      display.textContent = result.note;
      display.hidden = !result.note;
      form.elements.note.value = result.note;
      form.elements.version.value = result.version;
      updateRowLinks(row, result.links);
      editor.open = false;
      status.textContent = result.note ? '备注已保存。' : '备注已清除。';
      applyFilters();
      (row.hidden ? (unassigned.checked ? unassigned : search) : editor.querySelector('summary')).focus();
    } catch (error) {
      status.textContent = error.message;
    } finally {
      status.hidden = false;
      button.disabled = false;
    }
  });
});

async function copyShare(value, standalone = false) {
  const status = document.querySelector('#copy-status');
  const fallback = document.querySelector('#copy-fallback');
  try {
    await navigator.clipboard.writeText(value);
    fallback.value = '';
    fallback.hidden = true;
    status.textContent = standalone ? '已复制独立 SOCKS5 链接。账密明文传输，请仅在可信网络使用。' : '链接已复制，可在客户端从剪贴板导入。';
  } catch {
    fallback.value = value;
    fallback.hidden = false;
    fallback.focus();
    fallback.select();
    status.textContent = '已选中链接，请复制。';
  }
  status.hidden = false;
}

document.querySelectorAll('[data-share]').forEach((button) => {
  button.addEventListener('click', () => copyShare(button.dataset.share));
});

// Keep plaintext credentials out of bulk exports and automatic selection.
document.querySelectorAll('[data-socks-link]').forEach((button) => {
  button.addEventListener('click', () => copyShare(button.dataset.socksLink, true));
});

if (copyList) {
  copyList.addEventListener('click', () => {
    const links = relayRows.filter((row) => !row.hidden).flatMap((row) =>
      Array.from(row.querySelectorAll('[data-share]'), (button) => button.dataset.share));
    if (links.length) copyShare(links.join('\n'));
  });
}

document.querySelectorAll('[data-copy]').forEach((button) => {
  button.addEventListener('click', async () => {
    const input = document.getElementById(button.dataset.copy);
    input.select();
    try {
      await navigator.clipboard.writeText(input.value);
      button.textContent = '已复制';
    } catch {
      button.textContent = '已选中，请复制';
    }
  });
});

document.querySelectorAll('form[data-save]').forEach((form) => {
  const submit = form.querySelector('button[type=submit]');
  const label = submit.textContent;
  form.addEventListener('submit', () => {
    submit.disabled = true;
    submit.textContent = form.dataset.save;
  });
  window.addEventListener('pageshow', (event) => {
    if (!event.persisted) return;
    submit.disabled = false;
    submit.textContent = label;
  });
});
