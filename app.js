/* IOE Student Toolkit — app.js
   Vanilla JS, no dependencies. All data lives in localStorage under one key;
   nothing is ever sent to a server. Works from file:// and GitHub Pages. */

'use strict';

/* ---------- Storage ---------- */

const STORAGE_KEY = 'ioe-toolkit-v1';

const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday'];
// Nepal teaching week is Sunday–Friday; Saturday is the weekly holiday.

function defaultState() {
  return {
    // One clearly-labelled EXAMPLE row only. Real routine is unknown —
    // the user fills it in. Nothing else is invented.
    routine: [
      {
        id: 'example-1', day: 0, start: '10:15', end: '11:15',
        subject: 'Communication English', teacher: '—', room: '—',
        isExample: true
      }
    ],
    // The ONE verified real entry: Assignment I, Communication English,
    // posted by Shiksha Karki on 2026-12-06, due Sunday 2026-12-13.
    assignments: [
      {
        id: 'seed-assignment-1', subject: 'Communication English',
        title: 'Assignment I — Technical Communication (Unit I)',
        due: '2026-12-13', status: 'todo'
      }
    ],
    exams: [],
    // Only "Communication English" is verified for this semester.
    subjects: ['Communication English']
  };
}

function loadState() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return defaultState();
    const parsed = JSON.parse(raw);
    // Tolerate older/partial data: fill any missing top-level list.
    const base = defaultState();
    return {
      routine: Array.isArray(parsed.routine) ? parsed.routine : base.routine,
      assignments: Array.isArray(parsed.assignments) ? parsed.assignments : base.assignments,
      exams: Array.isArray(parsed.exams) ? parsed.exams : base.exams,
      subjects: Array.isArray(parsed.subjects) ? parsed.subjects : base.subjects
    };
  } catch (e) {
    console.warn('Could not read saved data, starting fresh.', e);
    return defaultState();
  }
}

function saveState() {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  } catch (e) {
    console.warn('Could not save data (storage may be full or blocked).', e);
  }
}

let state = loadState();

/* ---------- Small helpers ---------- */

const $ = (id) => document.getElementById(id);

// Escape user-supplied text before injecting it into HTML.
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

function newId() {
  return 'id-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8);
}

// Whole-day difference between two YYYY-MM-DD dates (or today and a date).
function daysUntil(dateStr) {
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const target = new Date(dateStr + 'T00:00:00');
  if (isNaN(target)) return null;
  return Math.round((target - today) / 86400000);
}

function dueLabel(dateStr) {
  const d = daysUntil(dateStr);
  if (d === null) return 'No date';
  if (d < 0) return Math.abs(d) === 1 ? 'Overdue by 1 day' : 'Overdue by ' + Math.abs(d) + ' days';
  if (d === 0) return 'Due today';
  if (d === 1) return 'Due tomorrow';
  return d + ' days left';
}

function dueBadgeClass(dateStr, status) {
  if (status === 'done') return 'done';
  const d = daysUntil(dateStr);
  if (d === null) return '';
  if (d < 0) return 'overdue';
  if (d <= 3) return 'soon';
  return '';
}

function formatTime(hhmm) {
  const [h, m] = hhmm.split(':').map(Number);
  const ampm = h >= 12 ? 'PM' : 'AM';
  const hour12 = h % 12 === 0 ? 12 : h % 12;
  return hour12 + ':' + String(m).padStart(2, '0') + ' ' + ampm;
}

/* ---------- Today + next class ---------- */

function renderToday() {
  const now = new Date();
  $('todayDate').textContent = now.toLocaleDateString('en-GB', {
    day: 'numeric', month: 'short', year: 'numeric'
  });
  $('todayDay').textContent = now.toLocaleDateString('en-GB', { weekday: 'long' });
}

function renderNextClass() {
  const now = new Date();
  const currentMinutes = now.getHours() * 60 + now.getMinutes();
  // JS getDay(): 0 = Sunday … 6 = Saturday. Teaching days are 0–5.
  const todayIdx = now.getDay();

  // Look ahead up to 7 days for the next class (handles Saturday + evenings).
  for (let offset = 0; offset < 7; offset++) {
    const dayIdx = (todayIdx + offset) % 7;
    if (dayIdx > 5) continue; // Saturday: no classes
    const todays = state.routine
      .filter((c) => c.day === dayIdx)
      .sort((a, b) => a.start.localeCompare(b.start));
    for (const cls of todays) {
      const [h, m] = cls.start.split(':').map(Number);
      const startMinutes = h * 60 + m;
      if (offset === 0 && startMinutes <= currentMinutes) continue; // already started
      const when = offset === 0 ? 'Today' : DAYS[dayIdx];
      $('nextClassText').textContent =
        when + ' · ' + formatTime(cls.start) + '–' + formatTime(cls.end) +
        ' — ' + cls.subject +
        (cls.room && cls.room !== '—' ? ' (' + cls.room + ')' : '') +
        (cls.isExample ? '  [example row — replace with your real routine]' : '');
      return;
    }
  }
  $('nextClassText').textContent = 'No classes in your routine yet. Add your first class below.';
}

/* ---------- Routine ---------- */

let editingClassId = null;

function renderRoutine() {
  const body = $('routineBody');
  const sorted = [...state.routine].sort((a, b) =>
    a.day - b.day || a.start.localeCompare(b.start));
  $('routineEmpty').hidden = sorted.length > 0;
  body.innerHTML = sorted.map((c) => (
    '<tr>' +
      '<td>' + DAYS[c.day] + '</td>' +
      '<td>' + esc(formatTime(c.start)) + ' – ' + esc(formatTime(c.end)) + '</td>' +
      '<td>' + esc(c.subject) +
        (c.isExample ? '<span class="example-tag">EXAMPLE</span>' : '') + '</td>' +
      '<td>' + esc(c.teacher || '—') + '</td>' +
      '<td>' + esc(c.room || '—') + '</td>' +
      '<td><button class="btn small" data-edit-class="' + esc(c.id) + '" type="button">Edit</button> ' +
          '<button class="btn small" data-del-class="' + esc(c.id) + '" type="button">Delete</button></td>' +
    '</tr>'
  )).join('');
}

function openClassForm(cls) {
  editingClassId = cls ? cls.id : null;
  $('classFormTitle').textContent = cls ? 'Edit class' : 'Add a class';
  $('classDay').value = cls ? cls.day : new Date().getDay() % 6;
  $('classStart').value = cls ? cls.start : '10:15';
  $('classEnd').value = cls ? cls.end : '11:15';
  $('classSubject').value = cls ? cls.subject : '';
  $('classTeacher').value = cls && cls.teacher !== '—' ? cls.teacher : '';
  $('classRoom').value = cls && cls.room !== '—' ? cls.room : '';
  $('classForm').hidden = false;
  $('classSubject').focus();
}

$('addClassBtn').addEventListener('click', () => openClassForm(null));
$('classCancelBtn').addEventListener('click', () => { $('classForm').hidden = true; });

$('classForm').addEventListener('submit', (e) => {
  e.preventDefault();
  const start = $('classStart').value;
  const end = $('classEnd').value;
  if (start >= end) {
    alert('End time must be after start time.');
    return;
  }
  const data = {
    day: Number($('classDay').value),
    start, end,
    subject: $('classSubject').value.trim(),
    teacher: $('classTeacher').value.trim() || '—',
    room: $('classRoom').value.trim() || '—',
    isExample: false
  };
  if (editingClassId) {
    const idx = state.routine.findIndex((c) => c.id === editingClassId);
    if (idx >= 0) state.routine[idx] = { ...state.routine[idx], ...data };
  } else {
    state.routine.push({ id: newId(), ...data });
  }
  saveState();
  $('classForm').hidden = true;
  renderRoutine();
  renderNextClass();
});

$('routineBody').addEventListener('click', (e) => {
  const editBtn = e.target.closest('[data-edit-class]');
  const delBtn = e.target.closest('[data-del-class]');
  if (editBtn) {
    const cls = state.routine.find((c) => c.id === editBtn.dataset.editClass);
    if (cls) openClassForm(cls);
  }
  if (delBtn) {
    const cls = state.routine.find((c) => c.id === delBtn.dataset.delClass);
    if (cls && confirm('Delete "' + cls.subject + '" on ' + DAYS[cls.day] + '?')) {
      state.routine = state.routine.filter((c) => c.id !== cls.id);
      saveState();
      renderRoutine();
      renderNextClass();
    }
  }
});

/* ---------- Assignments ---------- */

let editingAssignmentId = null;

function renderAssignments() {
  const sortBy = $('assignmentSort').value;
  const hideDone = $('hideDone').checked;
  let list = [...state.assignments];
  if (hideDone) list = list.filter((a) => a.status !== 'done');
  list.sort((a, b) => sortBy === 'subject'
    ? a.subject.localeCompare(b.subject) || a.due.localeCompare(b.due)
    : a.due.localeCompare(b.due));
  $('assignmentEmpty').hidden = list.length > 0;
  $('assignmentList').innerHTML = list.map((a) => (
    '<li>' +
      '<div><div class="item-title">' + esc(a.title) + '</div>' +
      '<div class="item-meta">' + esc(a.subject) + ' · due ' + esc(a.due) + '</div></div>' +
      '<div class="item-actions">' +
        '<span class="badge ' + dueBadgeClass(a.due, a.status) + '">' + esc(dueLabel(a.due)) + '</span>' +
        '<select data-status-assignment="' + esc(a.id) + '" aria-label="Status">' +
          ['todo', 'doing', 'done'].map((s) =>
            '<option value="' + s + '"' + (a.status === s ? ' selected' : '') + '>' +
            (s === 'todo' ? 'To do' : s === 'doing' ? 'Doing' : 'Done') + '</option>').join('') +
        '</select>' +
        '<button class="btn small" data-edit-assignment="' + esc(a.id) + '" type="button">Edit</button>' +
        '<button class="btn small" data-del-assignment="' + esc(a.id) + '" type="button">Delete</button>' +
      '</div>' +
    '</li>'
  )).join('');
}

function fillAssignmentSubjects(selected) {
  $('assignmentSubject').innerHTML = state.subjects
    .map((s) => '<option value="' + esc(s) + '"' + (s === selected ? ' selected' : '') + '>' + esc(s) + '</option>')
    .join('');
}

function openAssignmentForm(a) {
  editingAssignmentId = a ? a.id : null;
  $('assignmentFormTitle').textContent = a ? 'Edit assignment' : 'Add an assignment';
  fillAssignmentSubjects(a ? a.subject : state.subjects[0]);
  $('assignmentTitle').value = a ? a.title : '';
  $('assignmentDue').value = a ? a.due : '';
  $('assignmentStatus').value = a ? a.status : 'todo';
  $('assignmentForm').hidden = false;
  $('assignmentTitle').focus();
}

$('addAssignmentBtn').addEventListener('click', () => openAssignmentForm(null));
$('assignmentCancelBtn').addEventListener('click', () => { $('assignmentForm').hidden = true; });
$('assignmentSort').addEventListener('change', renderAssignments);
$('hideDone').addEventListener('change', renderAssignments);

$('assignmentForm').addEventListener('submit', (e) => {
  e.preventDefault();
  const data = {
    subject: $('assignmentSubject').value,
    title: $('assignmentTitle').value.trim(),
    due: $('assignmentDue').value,
    status: $('assignmentStatus').value
  };
  if (editingAssignmentId) {
    const idx = state.assignments.findIndex((a) => a.id === editingAssignmentId);
    if (idx >= 0) state.assignments[idx] = { ...state.assignments[idx], ...data };
  } else {
    state.assignments.push({ id: newId(), ...data });
  }
  saveState();
  $('assignmentForm').hidden = true;
  renderAssignments();
});

$('assignmentList').addEventListener('click', (e) => {
  const editBtn = e.target.closest('[data-edit-assignment]');
  const delBtn = e.target.closest('[data-del-assignment]');
  if (editBtn) {
    const a = state.assignments.find((x) => x.id === editBtn.dataset.editAssignment);
    if (a) openAssignmentForm(a);
  }
  if (delBtn) {
    const a = state.assignments.find((x) => x.id === delBtn.dataset.delAssignment);
    if (a && confirm('Delete assignment "' + a.title + '"?')) {
      state.assignments = state.assignments.filter((x) => x.id !== a.id);
      saveState();
      renderAssignments();
    }
  }
});

$('assignmentList').addEventListener('change', (e) => {
  const sel = e.target.closest('[data-status-assignment]');
  if (!sel) return;
  const a = state.assignments.find((x) => x.id === sel.dataset.statusAssignment);
  if (a) {
    a.status = sel.value;
    saveState();
    renderAssignments();
  }
});

/* ---------- Exams ---------- */

function renderExams() {
  const sorted = [...state.exams].sort((a, b) => a.date.localeCompare(b.date));
  $('examEmpty').hidden = sorted.length > 0;
  $('examList').innerHTML = sorted.map((ex) => (
    '<li>' +
      '<div><div class="item-title">' + esc(ex.name) + '</div>' +
      '<div class="item-meta">' + esc(ex.date) + '</div></div>' +
      '<div class="item-actions">' +
        '<span class="badge ' + (daysUntil(ex.date) < 0 ? 'overdue' : daysUntil(ex.date) <= 7 ? 'soon' : '') + '">' +
          esc(dueLabel(ex.date)) + '</span>' +
        '<button class="btn small" data-del-exam="' + esc(ex.id) + '" type="button">Delete</button>' +
      '</div>' +
    '</li>'
  )).join('');
}

$('addExamBtn').addEventListener('click', () => { $('examForm').hidden = false; $('examName').focus(); });
$('examCancelBtn').addEventListener('click', () => { $('examForm').hidden = true; });

$('examForm').addEventListener('submit', (e) => {
  e.preventDefault();
  state.exams.push({
    id: newId(),
    name: $('examName').value.trim(),
    date: $('examDate').value
  });
  saveState();
  $('examForm').hidden = true;
  $('examForm').reset();
  renderExams();
});

$('examList').addEventListener('click', (e) => {
  const delBtn = e.target.closest('[data-del-exam]');
  if (!delBtn) return;
  const ex = state.exams.find((x) => x.id === delBtn.dataset.delExam);
  if (ex && confirm('Delete exam "' + ex.name + '"?')) {
    state.exams = state.exams.filter((x) => x.id !== ex.id);
    saveState();
    renderExams();
  }
});

/* ---------- Subjects ---------- */

function renderSubjects() {
  $('subjectList').innerHTML = state.subjects.map((s) => (
    '<li><span>' + esc(s) + '</span>' +
    '<button class="btn small" data-del-subject="' + esc(s) + '" type="button">Remove</button></li>'
  )).join('');
  fillAssignmentSubjects($('assignmentSubject').value || state.subjects[0]);
}

$('subjectForm').addEventListener('submit', (e) => {
  e.preventDefault();
  const name = $('subjectName').value.trim();
  if (!name) return;
  if (state.subjects.includes(name)) {
    alert('That subject is already in the list.');
    return;
  }
  state.subjects.push(name);
  state.subjects.sort();
  saveState();
  $('subjectForm').reset();
  renderSubjects();
});

$('subjectList').addEventListener('click', (e) => {
  const delBtn = e.target.closest('[data-del-subject]');
  if (!delBtn) return;
  const name = delBtn.dataset.delSubject;
  const used = state.assignments.some((a) => a.subject === name) ||
               state.routine.some((c) => c.subject === name);
  if (used) {
    alert('"' + name + '" is used by a routine class or assignment. Remove those first.');
    return;
  }
  if (confirm('Remove subject "' + name + '"?')) {
    state.subjects = state.subjects.filter((s) => s !== name);
    saveState();
    renderSubjects();
  }
});

/* ---------- GPA calculator ----------
   Approximate IOE-style percentage bands. Labelled approximate in the UI;
   the exact bands can differ by syllabus, so treat this as a guide. */

const GRADE_BANDS = [
  [90, 4.0, 'A'], [80, 3.7, 'A-'], [70, 3.3, 'B+'], [60, 3.0, 'B'],
  [50, 2.7, 'B-'], [45, 2.3, 'C+'], [40, 2.0, 'C'], [35, 1.7, 'C-'],
  [32, 1.0, 'D'], [0, 0.0, 'F']
];

function gradePointFromMarks(marks) {
  for (const [min, gp] of GRADE_BANDS) {
    if (marks >= min) return gp;
  }
  return 0;
}

function gradeLetterFromMarks(marks) {
  for (const [min, , letter] of GRADE_BANDS) {
    if (marks >= min) return letter;
  }
  return 'F';
}

let gpaRows = [{ name: '', credit: 3, marks: '' }];

function renderGpaRows() {
  $('gpaRows').innerHTML = gpaRows.map((row, i) => (
    '<div class="gpa-row">' +
      '<input type="text" placeholder="Subject" value="' + esc(row.name) + '" data-gpa-name="' + i + '" aria-label="Subject">' +
      '<input type="number" min="0" max="10" step="0.5" placeholder="Credits" value="' + esc(row.credit) + '" data-gpa-credit="' + i + '" aria-label="Credit hours">' +
      '<input type="number" min="0" max="100" step="0.5" placeholder="Marks %" value="' + esc(row.marks) + '" data-gpa-marks="' + i + '" aria-label="Marks out of 100">' +
      '<button class="btn small" data-del-gpa="' + i + '" type="button" aria-label="Remove row">×</button>' +
    '</div>'
  )).join('');
  computeGpa();
}

function computeGpa() {
  let weighted = 0;
  let credits = 0;
  let counted = 0;
  for (const row of gpaRows) {
    const marks = parseFloat(row.marks);
    const credit = parseFloat(row.credit);
    if (isNaN(marks) || isNaN(credit) || credit <= 0) continue;
    weighted += gradePointFromMarks(marks) * credit;
    credits += credit;
    counted++;
  }
  if (counted === 0 || credits === 0) {
    $('gpaResult').textContent = 'Add marks to see your GPA.';
    return;
  }
  $('gpaResult').textContent =
    'GPA: ' + (weighted / credits).toFixed(2) + ' / 4.00  ·  ' +
    counted + (counted === 1 ? ' subject' : ' subjects') + ', ' + credits + ' credit hours (approximate bands)';
}

$('gpaAddRowBtn').addEventListener('click', () => {
  gpaRows.push({ name: '', credit: 3, marks: '' });
  renderGpaRows();
});

$('gpaResetBtn').addEventListener('click', () => {
  gpaRows = [{ name: '', credit: 3, marks: '' }];
  renderGpaRows();
});

$('gpaRows').addEventListener('input', (e) => {
  const nameInput = e.target.closest('[data-gpa-name]');
  const creditInput = e.target.closest('[data-gpa-credit]');
  const marksInput = e.target.closest('[data-gpa-marks]');
  if (nameInput) gpaRows[Number(nameInput.dataset.gpaName)].name = nameInput.value;
  if (creditInput) gpaRows[Number(creditInput.dataset.gpaCredit)].credit = creditInput.value;
  if (marksInput) gpaRows[Number(marksInput.dataset.gpaMarks)].marks = marksInput.value;
  computeGpa();
});

$('gpaRows').addEventListener('click', (e) => {
  const delBtn = e.target.closest('[data-del-gpa]');
  if (!delBtn) return;
  if (gpaRows.length === 1) {
    gpaRows = [{ name: '', credit: 3, marks: '' }];
  } else {
    gpaRows.splice(Number(delBtn.dataset.delGpa), 1);
  }
  renderGpaRows();
});

/* ---------- Data: export / import / wipe ---------- */

$('exportBtn').addEventListener('click', () => {
  const blob = new Blob([JSON.stringify(state, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  const stamp = new Date().toISOString().slice(0, 10);
  a.href = url;
  a.download = 'ioe-toolkit-backup-' + stamp + '.json';
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  $('dataStatus').textContent = 'Backup downloaded.';
});

$('importFile').addEventListener('change', (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    try {
      const parsed = JSON.parse(reader.result);
      if (!parsed || typeof parsed !== 'object') throw new Error('Not an object');
      // Reuse the same validation as loadState().
      const base = defaultState();
      state = {
        routine: Array.isArray(parsed.routine) ? parsed.routine : base.routine,
        assignments: Array.isArray(parsed.assignments) ? parsed.assignments : base.assignments,
        exams: Array.isArray(parsed.exams) ? parsed.exams : base.exams,
        subjects: Array.isArray(parsed.subjects) ? parsed.subjects : base.subjects
      };
      saveState();
      renderAll();
      $('dataStatus').textContent = 'Backup imported.';
    } catch (err) {
      $('dataStatus').textContent = 'Import failed: that file is not a valid IOE Toolkit backup.';
    }
    e.target.value = ''; // allow importing the same file again
  };
  reader.readAsText(file);
});

$('wipeBtn').addEventListener('click', () => {
  if (!confirm('Erase ALL routine, assignments, exams and subjects? Export a backup first if you want to keep them.')) return;
  state = defaultState();
  saveState();
  renderAll();
  $('dataStatus').textContent = 'All data erased. Fresh start loaded.';
});

/* ---------- Boot ---------- */

function renderAll() {
  renderToday();
  renderNextClass();
  renderRoutine();
  renderAssignments();
  renderExams();
  renderSubjects();
  renderGpaRows();
}

renderAll();
