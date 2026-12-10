'use strict';

// Ask for confirmation before submitting forms, or by buttons, marked with
// data-confirm. A declined choice of an autosubmit form is undone.
document.addEventListener('submit', (event) => {
  const message = event.submitter?.dataset.confirm || event.target.dataset.confirm;
  if (message && !window.confirm(message)) {
    event.preventDefault();
    if (event.target.hasAttribute('data-autosubmit')) {
      event.target.reset();
    }
  }
});

// Select all: a checkbox with data-select-all="name" checks every box of
// that name in its form, including boxes tied to it by the form attribute.
document.addEventListener('change', (event) => {
  const name = event.target.dataset?.selectAll;
  if (name && event.target.form) {
    for (const box of event.target.form.elements) {
      if (box.type === 'checkbox' && box.name === name) {
        box.checked = event.target.checked;
      }
    }
  }
});

// Approval page: a field inside a decision row selects that row, the
// submit button names the chosen action, and "new list" in the list field
// opens the dialog for the name of the new list.
const approveForm = document.querySelector('form.approve-form');
if (approveForm) {
  const submit = approveForm.querySelector('button[data-label-ignore]');
  const listField = approveForm.querySelector('select[name="list"]');
  const dialog = approveForm.querySelector('dialog.new-list');
  let chosenList = listField.value;
  const nameAction = () => {
    const ignore = approveForm.querySelector('input[name="decision"][value="ignore"]').checked;
    submit.textContent = ignore ? submit.dataset.labelIgnore : submit.dataset.labelApprove;
  };
  const selectRow = (field) => {
    const row = field.closest('label.opt');
    if (row && field.name !== 'decision') {
      row.querySelector('input[name="decision"]').checked = true;
    }
    nameAction();
  };
  approveForm.addEventListener('focusin', (event) => selectRow(event.target));
  approveForm.addEventListener('change', (event) => {
    selectRow(event.target);
    if (event.target === listField && listField.value === 'new') {
      dialog.showModal();
    } else if (event.target === listField) {
      chosenList = listField.value;
    }
  });
  dialog.querySelector('[data-close-dialog]').addEventListener('click', () => dialog.close());
  // Closing without creating the list restores the list chosen before.
  dialog.addEventListener('close', () => { listField.value = chosenList; });
}

// Live log: prepend rows that the server sends as server-sent events. The
// rows are rendered and escaped by the server's html/template engine. Rows
// with data-minute are grouped under a divider row per minute; the divider
// text is set with textContent. While paused, new rows wait in a queue.
const liveBody = document.querySelector('tbody[data-live]');
if (liveBody) {
  const maxRows = Number.parseInt(liveBody.dataset.maxRows, 10) || 200;
  const indicator = document.querySelector('[data-live-indicator]');
  const pause = document.querySelector('[data-live-pause]');
  const waiting = [];
  let paused = false;
  let offline = false;

  const showState = () => {
    if (!indicator) {
      return;
    }
    indicator.classList.toggle('offline', offline || paused);
    if (!indicator.dataset.labelRunning) {
      return;
    }
    if (offline) {
      indicator.textContent = indicator.dataset.labelOffline;
    } else if (paused) {
      indicator.textContent = indicator.dataset.labelPaused.replace('%d', String(waiting.length));
    } else {
      indicator.textContent = indicator.dataset.labelRunning;
    }
  };

  const divider = (minute) => {
    const row = document.createElement('tr');
    row.className = 'minute';
    row.dataset.minute = minute;
    const cell = row.insertCell();
    cell.colSpan = liveBody.closest('table')?.tHead?.rows[0]?.cells.length || 8;
    const label = document.createElement('span');
    label.textContent = minute;
    cell.append(label);
    return row;
  };

  const insert = (html) => {
    const template = document.createElement('template');
    template.innerHTML = html.trim();
    const row = template.content.firstElementChild;
    if (!row) {
      return;
    }
    const minute = row.dataset.minute;
    const first = liveBody.firstElementChild;
    if (minute && first && first.classList.contains('minute') && first.dataset.minute === minute) {
      first.after(row);
    } else {
      liveBody.prepend(row);
      if (minute) {
        liveBody.prepend(divider(minute));
      }
    }
    let rows = liveBody.querySelectorAll('tr:not(.minute)');
    while (rows.length > maxRows) {
      rows[rows.length - 1].remove();
      rows = liveBody.querySelectorAll('tr:not(.minute)');
    }
    while (liveBody.lastElementChild?.classList.contains('minute')) {
      liveBody.lastElementChild.remove();
    }
  };

  const source = new EventSource(liveBody.dataset.live);
  source.addEventListener('log', (event) => {
    if (paused) {
      waiting.push(event.data);
      showState();
    } else {
      insert(event.data);
    }
  });
  source.addEventListener('open', () => { offline = false; showState(); });
  source.addEventListener('error', () => { offline = true; showState(); });

  if (pause) {
    pause.hidden = false;
    pause.addEventListener('click', () => {
      paused = !paused;
      pause.textContent = paused ? pause.dataset.labelResume : pause.dataset.labelPause;
      pause.setAttribute('aria-pressed', String(paused));
      if (!paused) {
        for (const html of waiting.splice(0)) {
          insert(html);
        }
      }
      showState();
    });
  }
}

// Filter forms marked with data-autosubmit apply a choice right away.
document.addEventListener('change', (event) => {
  const form = event.target.form;
  if (form?.hasAttribute('data-autosubmit') && (event.target.type === 'radio' || event.target.tagName === 'SELECT')) {
    form.requestSubmit();
  }
});

// Header menus close when the user clicks anywhere outside of them, so
// only one is open at a time.
document.addEventListener('click', (event) => {
  for (const menu of document.querySelectorAll('details.head-menu[open]')) {
    if (!menu.contains(event.target)) {
      menu.open = false;
    }
  }
});

// Side menu on narrow screens: collapsed behind a toggle. Without script the
// toggle stays hidden and the menu stays open.
const navToggle = document.querySelector('[data-nav-toggle]');
if (navToggle) {
  navToggle.hidden = false;
  navToggle.addEventListener('click', () => {
    navToggle.setAttribute('aria-expanded', String(navToggle.getAttribute('aria-expanded') !== 'true'));
  });
}

// Colour scheme: follow the system, light or dark. The choice is kept in a
// cookie so that the server renders the right scheme without a flash.
const themeToggle = document.querySelector('[data-theme-toggle]');
if (themeToggle) {
  const order = ['auto', 'light', 'dark'];
  const prefix = themeToggle.textContent.split(':')[0];
  themeToggle.addEventListener('click', () => {
    const current = document.documentElement.dataset.theme || 'auto';
    const next = order[(order.indexOf(current) + 1) % order.length];
    if (next === 'auto') {
      delete document.documentElement.dataset.theme;
      document.cookie = 'sg_theme=; path=/; max-age=0; SameSite=Strict';
    } else {
      document.documentElement.dataset.theme = next;
      const secure = window.location.protocol === 'https:' ? '; Secure' : '';
      document.cookie = `sg_theme=${next}; path=/; max-age=31536000; SameSite=Strict${secure}`;
    }
    themeToggle.textContent = `${prefix}: ${themeToggle.dataset['label' + next[0].toUpperCase() + next.slice(1)]}`;
  });
}

// Statistics: zoomable timeline. The page loads the hourly series of the
// whole retention period once. The mouse wheel zooms around the pointer,
// dragging pans, a double click shows one day hour by hour. When the window
// rests, the URL and the server-rendered parts of the page follow it. Without
// script the server-rendered charts stay in place.
const statsTimeline = document.querySelector('[data-timeline]');
if (statsTimeline) {
  startTimeline(statsTimeline);
}

function startTimeline(root) {
  const HOUR = 3600;
  const MIN_HOURS = 12;
  const HOURLY_UP_TO = 72; // same limit as dailyAfter on the server
  const SETTLE_MS = 300;
  const LABEL_GAP_PX = 72;
  const SVG = 'http://www.w3.org/2000/svg';
  const labels = root.dataset;
  const tools = document.querySelector('[data-timeline-tools]');
  const unit = document.querySelector('[data-timeline-unit]');
  const errorBox = document.querySelector('[data-timeline-error]');
  const numbers = new Intl.NumberFormat(document.documentElement.lang || undefined);
  let series = null;
  let total = 0;
  let w0 = 0;
  let w1 = 0;
  let buckets = [];
  let settleTimer = 0;
  let pending = null;

  const svgElement = (name, attributes, parent) => {
    const element = document.createElementNS(SVG, name);
    for (const [key, value] of Object.entries(attributes)) {
      element.setAttribute(key, String(value));
    }
    parent.appendChild(element);
    return element;
  };
  const showError = (text) => {
    errorBox.textContent = text;
    errorBox.hidden = false;
  };

  // Time zone: series.offsets holds [unix, offset] from which an offset applies.
  const offsetAt = (unix) => {
    let offset = series.offsets[0][1];
    for (const [from, value] of series.offsets) {
      if (from > unix) {
        break;
      }
      offset = value;
    }
    return offset;
  };
  const unixOf = (index) => series.start + index * HOUR;
  const localDate = (index) => new Date((unixOf(index) + offsetAt(unixOf(index))) * 1000);
  const dayKey = (index) => Math.floor((unixOf(index) + offsetAt(unixOf(index))) / 86400);
  const two = (n) => String(n).padStart(2, '0');
  const dayLabel = (index) => {
    const date = localDate(index);
    return `${two(date.getUTCDate())}.${two(date.getUTCMonth() + 1)}.`;
  };
  const hourLabel = (index) => `${two(localDate(index).getUTCHours())}:00`;
  const urlBound = (index) => {
    const date = localDate(index);
    return `${date.getUTCFullYear()}-${two(date.getUTCMonth() + 1)}-${two(date.getUTCDate())}T${two(date.getUTCHours())}:00`;
  };
  // niceMax rounds the scale up so that its half is a whole number too.
  const niceMax = (largest) => {
    if (largest <= 2) {
      return 2;
    }
    const power = 10 ** Math.floor(Math.log10(largest));
    const step = [1, 2, 4, 10].find((factor) => factor * power >= largest);
    return step * power;
  };

  // Buckets: hours up to HOURLY_UP_TO, local days above.
  const hourly = () => w1 - w0 <= HOURLY_UP_TO;
  const makeBuckets = () => {
    const result = [];
    for (let index = w0; index < w1; index++) {
      const last = result[result.length - 1];
      if (last && !hourly() && dayKey(index) === last.day) {
        last.to = index + 1;
        last.allowed += series.allowed[index];
        last.denied += series.denied[index];
      } else {
        result.push({ from: index, to: index + 1, day: dayKey(index),
          allowed: series.allowed[index], denied: series.denied[index] });
      }
    }
    return result;
  };

  const chart = document.createElementNS(SVG, 'svg');
  chart.setAttribute('class', 'timeline-chart');
  chart.setAttribute('role', 'img');
  chart.setAttribute('tabindex', '0');
  chart.setAttribute('aria-label', labels.labelChart);
  const overview = document.createElementNS(SVG, 'svg');
  overview.setAttribute('class', 'timeline-overview');
  overview.setAttribute('role', 'img');
  overview.setAttribute('aria-label', labels.labelOverview);
  const tip = document.createElement('div');
  tip.className = 'timeline-tip';
  tip.hidden = true;

  // Geometry of the chart in pixels.
  const geometry = () => {
    const width = Math.max(chart.clientWidth, 200);
    return { width, left: 52, right: 8, top: 10, middle: 140, gap: 6, bottom: 222, height: 246 };
  };
  const xOf = (index, g) => g.left + ((index - w0) / (w1 - w0)) * (g.width - g.left - g.right);
  const indexAt = (clientX) => {
    const g = geometry();
    const box = chart.getBoundingClientRect();
    const ratio = (clientX - box.left - g.left) / (box.width - g.left - g.right);
    return w0 + Math.min(Math.max(ratio, 0), 1) * (w1 - w0);
  };

  const drawChart = () => {
    const g = geometry();
    chart.setAttribute('viewBox', `0 0 ${g.width} ${g.height}`);
    chart.replaceChildren();
    buckets = makeBuckets();
    const maxAllowed = niceMax(Math.max(0, ...buckets.map((b) => b.allowed)));
    const maxDenied = niceMax(Math.max(0, ...buckets.map((b) => b.denied)));
    const upper = g.middle - g.top;
    const lower = g.bottom - g.middle - g.gap;
    for (const fraction of [0.5, 1]) {
      const yUp = g.middle - upper * fraction;
      const yDown = g.middle + g.gap + lower * fraction;
      for (const [y, value] of [[yUp, maxAllowed * fraction], [yDown, maxDenied * fraction]]) {
        svgElement('line', { class: 'grid', x1: g.left, x2: g.width - g.right, y1: y, y2: y }, chart);
        svgElement('text', { class: 'tick', x: g.left - 6, y: y + 4, 'text-anchor': 'end' }, chart)
          .textContent = numbers.format(Math.round(value));
      }
    }
    for (const bucket of buckets) {
      const x = xOf(bucket.from, g);
      const slot = xOf(bucket.to, g) - x;
      const width = Math.max(slot - (slot > 6 ? 2 : 0.5), 1);
      const allowedHeight = (upper * bucket.allowed) / maxAllowed;
      const deniedHeight = (lower * bucket.denied) / maxDenied;
      if (allowedHeight > 0) {
        svgElement('rect', { class: 'c1', x, y: g.middle - allowedHeight, width, height: allowedHeight }, chart);
      }
      if (deniedHeight > 0) {
        svgElement('rect', { class: 'c2', x, y: g.middle + g.gap, width, height: deniedHeight }, chart);
      }
    }
    svgElement('line', { class: 'baseline', x1: g.left, x2: g.width - g.right,
      y1: g.middle + g.gap / 2, y2: g.middle + g.gap / 2 }, chart);
    svgElement('text', { class: 'series-name c1-text', x: g.left + 4, y: g.top + 10 }, chart).textContent = labels.labelAllowed;
    svgElement('text', { class: 'series-name c2-text', x: g.left + 4, y: g.bottom - 4 }, chart).textContent = labels.labelDenied;
    drawAxis(g);
    unit.textContent = hourly() ? labels.labelHour : labels.labelDay;
  };

  // Axis labels at least LABEL_GAP_PX apart: hours (midnight shows the date)
  // or days.
  const drawAxis = (g) => {
    lastLabelX = -Infinity;
    const perHour = (g.width - g.left - g.right) / (w1 - w0);
    if (hourly()) {
      const step = [1, 2, 3, 6, 12, 24].find((hours) => hours * perHour >= LABEL_GAP_PX) || 24;
      for (let index = w0; index < w1; index++) {
        const hour = localDate(index).getUTCHours();
        if (hour % step === 0) {
          axisLabel(xOf(index, g), hour === 0 ? dayLabel(index) : hourLabel(index), g);
        }
      }
      return;
    }
    const step = [1, 2, 7, 14, 28, 56, 91].find((days) => days * 24 * perHour >= LABEL_GAP_PX) || 91;
    for (const bucket of buckets) {
      if (bucket.day % step === 0) {
        axisLabel(xOf(bucket.from, g), dayLabel(bucket.from), g);
      }
    }
  };
  // axisLabel skips labels that would touch the previous one or the edges.
  let lastLabelX = -Infinity;
  const axisLabel = (x, text, g) => {
    if (x - lastLabelX < LABEL_GAP_PX * 0.8 || x < g.left + 16 || x > g.width - g.right - 16) {
      return;
    }
    lastLabelX = x;
    svgElement('text', { class: 'tick', x, y: g.height - 4, 'text-anchor': 'middle' }, chart).textContent = text;
  };

  // Overview: one bar per local day over the whole series, window marked.
  const drawOverview = () => {
    const width = Math.max(overview.clientWidth, 200);
    const height = 40;
    overview.setAttribute('viewBox', `0 0 ${width} ${height}`);
    overview.replaceChildren();
    const days = [];
    for (let index = 0; index < total; index++) {
      const key = dayKey(index);
      const last = days[days.length - 1];
      const value = series.allowed[index] + series.denied[index];
      if (last && last.day === key) {
        last.value += value;
        last.to = index + 1;
      } else {
        days.push({ day: key, from: index, to: index + 1, value });
      }
    }
    const largest = Math.max(1, ...days.map((day) => day.value));
    for (const day of days) {
      const x = (day.from / total) * width;
      const barHeight = ((height - 4) * day.value) / largest;
      if (barHeight > 0) {
        svgElement('rect', { class: 'day', x, y: height - barHeight, width: Math.max(((day.to - day.from) / total) * width - 1, 1), height: barHeight }, overview);
      }
    }
    const left = (w0 / total) * width;
    svgElement('rect', { class: 'window', x: left, y: 0.5, width: Math.max(((w1 - w0) / total) * width, 3), height: height - 1, rx: 3 }, overview);
  };

  const render = () => {
    drawChart();
    drawOverview();
  };

  // Window changes, clamped to [MIN_HOURS, total] and the series.
  const setWindow = (from, to) => {
    const span = Math.round(Math.min(total, Math.max(MIN_HOURS, to - from)));
    const start = Math.round(Math.min(Math.max(from, 0), total - span));
    if (start === w0 && start + span === w1) {
      return;
    }
    w0 = start;
    w1 = start + span;
    render();
    clearTimeout(settleTimer);
    settleTimer = setTimeout(followWindow, SETTLE_MS);
  };
  const zoom = (factor, anchor) => {
    const span = (w1 - w0) * factor;
    const share = (anchor - w0) / (w1 - w0);
    setWindow(anchor - span * share, anchor - span * share + span);
  };
  const pan = (hours) => setWindow(w0 + hours, w1 + hours);

  // The rest of the page: the server renders it for the window; the parts
  // marked with data-stats-part are swapped in.
  const followWindow = async () => {
    const query = new URLSearchParams({ from: urlBound(w0), to: urlBound(w1) });
    const address = `/stats?${query}`;
    window.history.replaceState(null, '', address);
    if (pending) {
      pending.abort();
    }
    pending = new AbortController();
    try {
      const response = await fetch(address, { signal: pending.signal });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }
      const page = new DOMParser().parseFromString(await response.text(), 'text/html');
      for (const part of document.querySelectorAll('[data-stats-part]')) {
        const replacement = page.querySelector(`[data-stats-part="${part.dataset.statsPart}"]`);
        if (replacement) {
          part.replaceWith(document.importNode(replacement, true));
        }
      }
      errorBox.hidden = true;
    } catch (error) {
      if (error.name !== 'AbortError') {
        showError(`${labels.labelUpdateFailed} (${error.message})`);
      }
    }
  };

  const showTip = (event) => {
    const position = indexAt(event.clientX);
    const bucket = buckets.find((b) => position >= b.from && position < b.to);
    if (!bucket) {
      tip.hidden = true;
      return;
    }
    const title = hourly()
      ? `${dayLabel(bucket.from)} ${hourLabel(bucket.from)}–${hourLabel(bucket.to)}`
      : dayLabel(bucket.from);
    const lines = [[title, ''], [labels.labelAllowed, 'c1'], [labels.labelDenied, 'c2']];
    const values = [null, bucket.allowed, bucket.denied];
    tip.replaceChildren(...lines.map(([text, swatch], index) => {
      const line = document.createElement('div');
      if (swatch) {
        const mark = document.createElement('span');
        mark.className = `swatch ${swatch}`;
        line.append(mark, `${text}: ${numbers.format(values[index])}`);
      } else {
        line.className = 'timeline-tip-title';
        line.textContent = text;
      }
      return line;
    }));
    tip.hidden = false;
    const box = root.getBoundingClientRect();
    const x = event.clientX - box.left;
    tip.style.left = `${Math.min(x + 14, box.width - tip.offsetWidth - 4)}px`;
  };

  let drag = null;
  chart.addEventListener('wheel', (event) => {
    event.preventDefault();
    zoom(event.deltaY > 0 ? 1.25 : 0.8, indexAt(event.clientX));
  }, { passive: false });
  chart.addEventListener('pointerdown', (event) => {
    drag = { x: event.clientX, from: w0, to: w1 };
    chart.setPointerCapture(event.pointerId);
    chart.classList.add('dragging');
  });
  chart.addEventListener('pointerup', () => {
    drag = null;
    chart.classList.remove('dragging');
  });
  chart.addEventListener('pointermove', (event) => {
    if (!drag) {
      showTip(event);
      return;
    }
    tip.hidden = true;
    const g = geometry();
    const hours = ((drag.x - event.clientX) / (chart.getBoundingClientRect().width - g.left - g.right)) * (drag.to - drag.from);
    setWindow(drag.from + hours, drag.to + hours);
  });
  chart.addEventListener('pointerleave', () => {
    tip.hidden = true;
  });
  chart.addEventListener('dblclick', (event) => {
    const position = Math.floor(indexAt(event.clientX));
    let from = position;
    while (from > 0 && dayKey(from - 1) === dayKey(position)) {
      from--;
    }
    let to = position + 1;
    while (to < total && dayKey(to) === dayKey(position)) {
      to++;
    }
    setWindow(from, to);
  });
  chart.addEventListener('keydown', (event) => {
    const step = Math.max(1, Math.round((w1 - w0) / 5));
    const actions = {
      ArrowLeft: () => pan(-step), ArrowRight: () => pan(step),
      '+': () => zoom(0.5, (w0 + w1) / 2), '=': () => zoom(0.5, (w0 + w1) / 2), '-': () => zoom(2, (w0 + w1) / 2),
    };
    if (actions[event.key]) {
      event.preventDefault();
      actions[event.key]();
    }
  });
  overview.addEventListener('pointerdown', (event) => {
    const box = overview.getBoundingClientRect();
    const center = ((event.clientX - box.left) / box.width) * total;
    const span = w1 - w0;
    setWindow(center - span / 2, center + span / 2);
  });
  tools.addEventListener('click', (event) => {
    const button = event.target.closest('[data-zoom]');
    if (button) {
      zoom(button.dataset.zoom === 'in' ? 0.5 : 2, (w0 + w1) / 2);
    }
  });

  fetch(labels.seriesUrl)
    .then((response) => {
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }
      return response.json();
    })
    .then((data) => {
      series = data;
      total = data.allowed.length;
      const from = Math.round((Number(labels.from) - data.start) / HOUR);
      const to = Math.round((Number(labels.to) - data.start) / HOUR);
      const span = Math.min(total, Math.max(MIN_HOURS, to - from));
      w0 = Math.min(Math.max(from, 0), total - span);
      w1 = w0 + span;
      root.replaceChildren(chart, overview, tip);
      root.classList.add('interactive');
      tools.hidden = false;
      render();
      new ResizeObserver(render).observe(root);
    })
    .catch((error) => showError(labels.labelFailed.replace('%s', error.message)));
}
