'use strict';
const $ = s => document.querySelector(s);
let my = null, peer = null, events = null;

const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};

async function api(path, body) {
  const res = await fetch('/api/' + path, body === undefined ? {} : {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && my) logoutLocal();
    throw new Error(data.error || 'Нет связи с сервером');
  }
  return data;
}

function show(id) {
  document.querySelectorAll('.screen').forEach(s => s.hidden = s.id !== id);
}

function avatar(user) {
  if (user.avatar) {
    const img = el('img', 'avatar');
    img.src = user.avatar; img.alt = '';
    return img;
  }
  return el('div', 'avatar', user.banned ? '🚫' : [...user.nickname][0].toUpperCase());
}

const hhmm = t => new Date(t).toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' });
const dayName = t => new Date(t).toLocaleDateString('ru-RU', { day: 'numeric', month: 'long' });
const isToday = t => new Date(t).toDateString() === new Date().toDateString();

function nameNode(user, tag = 'b') {
  const n = el(tag, 'name');
  n.append(el('span', '', user.nickname));
  if (user.verified) {
    const v = el('i', 'badge', '✓');
    v.title = 'Подтверждённый аккаунт';
    n.append(v);
  }
  return n;
}

function row(user, sub, time) {
  const b = el('button', 'row');
  const info = el('div', 'info');
  info.append(nameNode(user), el('small', '', sub));
  if (my.admin) info.append(el('small', 'uid', 'ID ' + user.id));
  b.append(avatar(user), info);
  if (time) b.append(el('time', '', isToday(time) ? hhmm(time) : new Date(time).toLocaleDateString('ru-RU', { day: '2-digit', month: '2-digit' })));
  b.onclick = () => openChat(user);
  return b;
}

// ---------- вход и регистрация ----------
let registering = false;
function authMode(value) {
  registering = value;
  $('#newname').hidden = !value;
  $('#newname').required = value;
  $('#password').autocomplete = value ? 'new-password' : 'current-password';
  $('#password').placeholder = value ? 'Пароль (от 8 символов)' : 'Пароль';
  $('#auth-title').textContent = value ? 'Новый аккаунт' : 'Вход в аккаунт';
  $('#auth-go').textContent = value ? 'Создать аккаунт' : 'Войти';
  $('#auth-switch').textContent = value ? 'Уже есть аккаунт? Войти' : 'Нет аккаунта? Регистрация';
  $('#auth-error').textContent = '';
}
$('#auth-switch').onclick = () => authMode(!registering);

$('#f-auth').onsubmit = async e => {
  e.preventDefault();
  $('#auth-go').disabled = true;
  $('#auth-error').textContent = '';
  try {
    const body = { login: $('#login').value, password: $('#password').value };
    if (registering) await api('register', { ...body, nickname: $('#newname').value });
    else await api('login', body);
    $('#password').value = '';
    await start();
  } catch (err) { $('#auth-error').textContent = err.message; }
  finally { $('#auth-go').disabled = false; }
};

function logoutLocal() {
  my = null; peer = null;
  if (events) events.close();
  events = null;
  ['#chats', '#messages', '#results', '#summary', '#admin-result'].forEach(s => $(s).replaceChildren());
  ['#login', '#password', '#newname', '#query', '#text', '#target'].forEach(s => $(s).value = '');
  show('auth'); authMode(false);
}

// ---------- список чатов ----------
async function loadChats() {
  const chats = await api('chats');
  if (!chats.length) {
    $('#chats').replaceChildren(el('div', 'empty', 'Пока нет чатов. Нажми на лупу вверху, чтобы найти человека по никнейму'));
    return;
  }
  $('#chats').replaceChildren(...chats.map(c => row(c.user, (c.last.mine ? 'Ты: ' : '') + c.last.text, c.last.time)));
}

async function openList() {
  peer = null;
  show('list');
  await loadChats();
}

// ---------- поиск ----------
let searchTimer, searchNo = 0;
$('#open-search').onclick = () => {
  $('#query').value = '';
  $('#results').replaceChildren(el('div', 'empty', 'Начни вводить никнейм'));
  show('search');
  $('#query').focus();
};
$('#query').oninput = () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(async () => {
    const no = ++searchNo, text = $('#query').value.trim();
    const users = text ? await api('search?q=' + encodeURIComponent(text)) : [];
    if (no !== searchNo) return;
    $('#results').replaceChildren(...(users.length
      ? users.map(u => row(u, 'Нажми, чтобы написать'))
      : [el('div', 'empty', text ? 'Никого не нашли' : 'Начни вводить никнейм')]));
  }, 250);
};

// ---------- переписка ----------
function addMessage(m) {
  const box = $('#messages');
  if (box.querySelector(`[data-id="${m.id}"]`)) return;
  const empty = box.querySelector('.empty');
  if (empty) empty.remove();
  const day = new Date(m.time).toDateString();
  const last = box.querySelector('.msg:last-of-type');
  if (!last || last.dataset.day !== day) box.append(el('div', 'day', dayName(m.time)));
  const item = el('div', 'msg' + (m.from === my.id ? ' mine' : ''));
  item.dataset.id = m.id; item.dataset.day = day;
  item.append(el('div', '', m.text), el('time', '', hhmm(m.time)));
  box.append(item);
  box.scrollTop = box.scrollHeight;
}

function renderPeer() {
  const info = el('div', 'info');
  info.append(nameNode(peer));
  if (my.admin) info.append(el('small', 'uid', 'ID ' + peer.id));
  $('#peer').replaceChildren(avatar(peer), info);
  $('#f-send').hidden = peer.banned;
  $('#blocked-note').hidden = !peer.banned;
}

async function openChat(user) {
  peer = user;
  renderPeer();
  $('#messages').replaceChildren();
  show('chat');
  $('#text').value = ''; grow(); // высоту поля можно считать только когда экран виден
  const list = await api('messages?with=' + user.id);
  if (peer !== user) return;
  if (!list.length) $('#messages').append(el('div', 'empty', 'Напиши первое сообщение'));
  list.forEach(addMessage);
}

function grow() {
  const t = $('#text');
  t.style.height = 'auto';
  t.style.height = t.scrollHeight + 2 + 'px';
}
$('#text').oninput = grow;
$('#text').onkeydown = e => {
  // на компьютере Enter отправляет, на телефоне — новая строка
  if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && matchMedia('(pointer: fine)').matches) {
    e.preventDefault(); $('#f-send').requestSubmit();
  }
};
let sending = false;
$('#f-send').onsubmit = async e => {
  e.preventDefault();
  const text = $('#text').value.trim(), to = peer;
  if (!text || !to || sending) return;
  sending = true;
  try {
    const m = await api('messages', { to: to.id, text });
    if (peer === to) { addMessage(m); $('#text').value = ''; grow(); $('#text').focus(); }
  } catch (err) { alert(err.message); }
  finally { sending = false; }
};
// кнопка отправки не должна закрывать клавиатуру
$('.send').onpointerdown = e => e.preventDefault();

// ---------- настройки ----------
function renderSettings() {
  const info = el('div', 'muted', 'ID ' + my.id);
  $('#summary').replaceChildren(avatar(my), nameNode(my, 'strong'), info);
  $('#tab-admin').hidden = !my.admin;
  $('#my-avatar').replaceChildren(avatar(my));
  $('#my-name').replaceChildren(nameNode(my, 'span'));
  $('#my-id').textContent = 'ID ' + my.id;
  $('#remove-photo').hidden = !my.avatar;
  $('#rename').value = my.nickname;
  $('#rename').disabled = $('#rename-btn').disabled = !!my.nextNameChange;
  $('#rename-hint').textContent = my.nextNameChange
    ? 'Сменить можно будет ' + dayName(my.nextNameChange) + ' в ' + hhmm(my.nextNameChange)
    : 'Менять можно раз в неделю';
}
$('#open-settings').onclick = () => { renderSettings(); show('settings'); };
$('#tab-account').onclick = () => { $('#settings-error').textContent = ''; renderSettings(); show('account'); };
$('#tab-admin').onclick = () => { $('#admin-result').textContent = ''; show('admin'); };

$('#f-admin').onsubmit = e => e.preventDefault();
document.querySelectorAll('[data-action]').forEach(b => b.onclick = async () => {
  const out = $('#admin-result');
  out.className = ''; out.textContent = '';
  b.disabled = true;
  try { out.textContent = (await api('admin', { action: b.dataset.action, id: $('#target').value.trim() })).message; }
  catch (err) { out.className = 'error'; out.textContent = err.message; }
  finally { b.disabled = false; }
});

async function change(path, body) {
  $('#settings-error').textContent = '';
  try { my = await api(path, body); renderSettings(); }
  catch (err) { $('#settings-error').textContent = err.message; }
}
$('#f-rename').onsubmit = e => { e.preventDefault(); change('nickname', { nickname: $('#rename').value }); };
$('#remove-photo').onclick = () => change('avatar', { image: null });

// фото обрезается в квадрат 256×256 прямо на телефоне
$('#file').onchange = async () => {
  const file = $('#file').files[0];
  $('#file').value = '';
  if (!file) return;
  try {
    const img = await createImageBitmap(file);
    const side = Math.min(img.width, img.height);
    const c = el('canvas'); c.width = c.height = 256;
    c.getContext('2d').drawImage(img, (img.width - side) / 2, (img.height - side) / 2, side, side, 0, 0, 256, 256);
    await change('avatar', { image: c.toDataURL('image/jpeg', 0.85) });
  } catch { $('#settings-error').textContent = 'Не получилось открыть это фото'; }
};

$('#logout').onclick = $('#banned-logout').onclick = async () => { await api('logout', {}); logoutLocal(); };
$('#delete').onclick = () => $('#confirm').showModal();
$('#no').onclick = () => $('#confirm').close();
$('#yes').onclick = async () => {
  $('#confirm').close();
  try { await api('delete', {}); logoutLocal(); }
  catch (err) { $('#settings-error').textContent = err.message; }
};

document.querySelectorAll('.back').forEach(b => b.onclick = () => {
  if (b.closest('#account, #admin')) { renderSettings(); show('settings'); }
  else openList();
});

// после бана, разбана или выдачи галочки обновляем всё на экране
async function refresh() {
  my = await api('me');
  if (my.banned) { peer = null; $('#confirm').close(); show('banned'); return; }
  if (!$('#banned').hidden || (!my.admin && !$('#admin').hidden)) return openList();
  renderSettings();
  if (!$('#list').hidden) await loadChats();
  if (!$('#search').hidden) $('#query').oninput();
  if (peer) {
    const p = peer;
    Object.assign(p, await api('user?id=' + p.id));
    if (peer === p) renderPeer();
  }
}

// ---------- запуск ----------
function listen() {
  if (events) events.close();
  events = new EventSource('/api/events');
  // после обрыва связи подгружаем пропущенное
  events.onopen = async () => {
    await refresh();
    if (my.banned) return;
    if (peer) { const p = peer; const list = await api('messages?with=' + p.id); if (peer === p) list.forEach(addMessage); }
  };
  events.onmessage = e => {
    const data = JSON.parse(e.data);
    if (data.type === 'message') {
      const m = data.message;
      if (peer && (m.from === peer.id || m.to === peer.id)) addMessage(m);
      if (!$('#list').hidden) loadChats();
    }
    if (data.type === 'refresh') refresh();
    if (data.type === 'gone') {
      if (peer && peer.id === data.id) openList();
      else if (!$('#list').hidden) loadChats();
    }
  };
}

async function start() {
  my = await api('me');
  listen();
  if (my.banned) show('banned');
  else await openList();
}

start().catch(() => { show('auth'); authMode(false); });
