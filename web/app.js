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
const dnsAll = document.querySelector('#detect-dns');
const dnsTests = Array.from(document.querySelectorAll('[data-dns-test]'));
const dnsChoices = Array.from(document.querySelectorAll('[data-dns-choice]'));
let runningDns = false;
let stopDns = false;
let detecting = false;

function missingRows() {
  return relayRows.filter((row) => !row.hidden && row.dataset.exitReady !== 'yes' && row.querySelector('[data-detect]'));
}

function updateDetectControls() {
  if (dnsAll) {
    dnsAll.disabled = runningDns ? stopDns : detecting || !dnsRows().length;
    dnsAll.textContent = runningDns ? (stopDns ? '正在停止…' : '停止检测') : '检测 DNS';
  }
  dnsTests.forEach(button => { button.disabled = detecting; });
  dnsChoices.forEach(choice => {
    choice.disabled = detecting;
    choice.parentElement.querySelector('[data-dns-apply]').disabled = detecting;
  });
  detectButtons.forEach((button) => { button.disabled = detecting; });
  if (detectMissing) detectMissing.disabled = detecting || missingRows().length === 0;
}

function applyFilters() {
  const query = search.value.trim().toLowerCase();
  relayRows.forEach((row) => {
    const hasNote = !row.querySelector('[data-node-note]').hidden;
    row.hidden = (liteOnly.checked && row.dataset.mode !== 'lite') || (unassigned.checked && hasNote) || (idleOnly?.checked && row.dataset.idle !== 'yes') ||
      (query && !Array.from(row.querySelectorAll('.entry,.node-note,.mono,[data-exit-result],[data-dns-result],td:first-child small,.state,select option:checked'))
        .some(item => item.textContent.toLowerCase().includes(query)));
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
    idleOnly.closest('label').hidden = document.querySelector('#hide-usage').hidden;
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
  if (!response.ok) throw Object.assign(new Error(result.error || failure), {status: response.status});
  return result;
}

const showUsage = document.querySelector('#show-usage');
if (showUsage) {
  const hideUsage = document.querySelector('#hide-usage');
  const status = document.querySelector('#usage-status');
  let loading = false;

  function showSnapshot(snapshot) {
    const visible = Boolean(snapshot);
    hideUsage.hidden = idleOnly.closest('label').hidden = !visible;
    document.querySelector('#usage-hint').hidden = !visible;
    showUsage.textContent = visible ? '刷新使用情况' : '查看使用情况';
    if (!visible) idleOnly.checked = false;
    deleteControls.elements.activity.value = visible ? '1' : '';
    for (const row of relayRows) {
      const value = snapshot?.[row.dataset.port];
      row.dataset.idle = value?.idle ? 'yes' : 'no';
      const lines = (value?.lines || []).map((line, i) => {
        const span = document.createElement('small');
        if (!i) span.className = 'activity-now';
        span.textContent = line;
        return span;
      });
      row.querySelector('[data-usage]').replaceChildren(...lines);
      for (const link of row.querySelectorAll('a[href*="?ports="]')) {
        const url = new URL(link.href);
        if (visible) url.searchParams.set('activity', '1');
        else url.searchParams.delete('activity');
        link.href = url.href;
      }
    }
    const url = new URL(location.href);
    if (visible) url.searchParams.set('activity', '1');
    else url.searchParams.delete('activity');
    history.replaceState(null, '', url);
    status.hidden = true;
    applyFilters();
  }

  showUsage.addEventListener('click', async event => {
    if (event.ctrlKey || event.metaKey || event.shiftKey) return;
    event.preventDefault();
    if (loading) return;
    loading = true;
    status.hidden = false;
    status.textContent = '正在读取使用情况…';
    try {
      const data = await postJson('/activity', new URLSearchParams({csrf: relayTable.dataset.csrf}),
        '读取失败，请稍后再试。');
      if (Object.keys(data).length !== relayRows.length || relayRows.some(row =>
        data[row.dataset.port]?.version !== row.querySelector('[data-note] [name="version"]').value)) {
        throw new Error('节点已变化，请刷新页面后重试。');
      }
      showSnapshot(data);
    } catch (error) {
      status.textContent = error.message;
    } finally {
      loading = false;
    }
  });
  hideUsage.addEventListener('click', event => {
    event.preventDefault();
    if (loading) return;
    showSnapshot(null);
    showUsage.focus();
  });
}

function updateRowLinks(row, links) {
  row.querySelectorAll('[data-share-kind]').forEach((copy) => {
    const value = links[copy.dataset.shareKind];
    if (value) copy.dataset.share = value;
  });
}

function dnsRows() {
  return dnsTests.filter(button => !button.closest('tr').hidden &&
    !button.closest('tr').querySelector('[data-dns-choice][data-pending]'));
}

function dnsFields(row) {
  return new URLSearchParams({csrf: relayTable.dataset.csrf,
    version: row.querySelector('[data-note] [name="version"]').value});
}

async function runDns(buttons) {
  if (detecting || !buttons.length) return;
  detecting = true;
  runningDns = true;
  stopDns = false;
  updateDetectControls();
  let done = 0;
  let failed = 0;
  try {
    for (const button of buttons) {
      const row = button.closest('tr');
      if (stopDns) break;
      if (row.hidden) continue;
      const output = row.querySelector('[data-dns-result]');
      output.hidden = false;
      output.textContent = '检测中…';
      reportDetection('正在检测 DNS ' + (done + 1) + ' / ' + buttons.length);
      try {
        const result = await postJson(button.dataset.dnsTest, dnsFields(row), 'DNS 检测失败。');
        output.textContent = result.text + (result.cached ? '（缓存）' : '');
        if (!result.ok) failed++;
      } catch (error) {
        output.textContent = error.message;
        failed++;
        if (error.status !== 400) stopDns = true;
      }
      done++;
    }
    reportDetection((stopDns ? '已停止' : '检测完成') + '，已测 ' + done + ' 条，结果不完整 ' + failed + ' 条。');
  } finally {
    detecting = runningDns = false;
    updateDetectControls();
  }
}

if (dnsAll) dnsAll.addEventListener('click', () => {
  if (runningDns) {
    stopDns = true;
    dnsAll.disabled = true;
    dnsAll.textContent = '正在停止…';
  } else {
    runDns(dnsRows());
  }
});
dnsTests.forEach(button => button.addEventListener('click', () => runDns([button])));

dnsChoices.forEach(choice => {
  const row = choice.closest('tr');
  const test = row.querySelector('[data-dns-test]');
  const apply = row.querySelector('[data-dns-apply]');
  const warning = row.querySelector('[data-dns-warning]');
  const output = row.querySelector('[data-dns-result]');
  const paused = row.dataset.toggle === 'resume';
  const version = row.querySelector('[data-note] [name="version"]');
  // Avoid cloning the full country list for every row on first paint.
  function expandChoices() {
    if (choice.options.length > 1) return;
    choice.replaceChildren(document.querySelector('#dns-options').content.cloneNode(true));
    choice.value = choice.dataset.dnsChoice;
  }
  choice.addEventListener('pointerdown', expandChoices, {once: true});
  choice.addEventListener('focus', expandChoices, {once: true});
  choice.addEventListener('keydown', expandChoices, {once: true});
  function showPending() {
    const pending = choice.value !== choice.dataset.dnsChoice;
    choice.toggleAttribute('data-pending', pending);
    if (test) test.hidden = pending;
    apply.hidden = warning.hidden = !pending;
    output.hidden = pending || !output.textContent;
    warning.textContent = !pending ? '' : paused ? '恢复启用时验证。' :
      row.dataset.mode === 'independent' ? '切换将短暂重启此入口。' : '切换将短暂重启整个共享组。';
    if (dnsAll) updateDetectControls();
  }
  choice.addEventListener('change', showPending);
  choice.addEventListener('keydown', event => {
    if (event.key === 'Escape') {
      choice.value = choice.dataset.dnsChoice;
      showPending();
    }
  });
  apply.addEventListener('click', async () => {
    if (detecting || choice.value === choice.dataset.dnsChoice) return;
    const fields = dnsFields(row);
    fields.set('exit_dns', choice.value);
    detecting = true;
    updateDetectControls();
    output.hidden = false;
    output.textContent = '正在切换…';
    try {
      const result = await postJson(choice.dataset.set, fields, '切换失败，请刷新核对。');
      version.value = result.version;
      choice.dataset.dnsChoice = choice.value;
      output.textContent = paused ? '已保存，启用时验证。' : '已切换，请重新检测。';
      if (detectStatus) detectStatus.hidden = true;
    } catch (error) {
      output.textContent = error.message;
      choice.value = choice.dataset.dnsChoice;
    } finally {
      detecting = false;
      showPending();
      updateDetectControls();
      choice.focus();
    }
  });
});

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
