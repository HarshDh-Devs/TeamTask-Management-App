require('dotenv').config();
const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const cors = require('cors');
const path = require('path');
const db = require('./database');

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, '../frontend')));

// Serve frontend files from the frontend folder
app.use(express.static(path.join(__dirname, '../frontend')));

const SECRET = process.env.JWT_SECRET || 'devsecretkey';

// ─── MIDDLEWARE: Check if user is logged in ───────────────────────────────────
function requireLogin(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) return res.status(401).json({ error: 'No token provided' });

  const token = authHeader.split(' ')[1]; // "Bearer <token>"
  try {
    const decoded = jwt.verify(token, SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    res.status(401).json({ error: 'Invalid token' });
  }
}

// ─── AUTH ROUTES ──────────────────────────────────────────────────────────────

// SIGNUP
app.post('/api/signup', (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password)
    return res.status(400).json({ error: 'All fields required' });

  const hashed = bcrypt.hashSync(password, 10);
  try {
    const result = db.prepare('INSERT INTO users (name, email, password) VALUES (?, ?, ?)').run(name, email, hashed);
    res.json({ message: 'Account created!', userId: result.lastInsertRowid });
  } catch (err) {
    res.status(400).json({ error: 'Email already exists' });
  }
});

// LOGIN
app.post('/api/login', (req, res) => {
  const { email, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user) return res.status(400).json({ error: 'User not found' });

  const isMatch = bcrypt.compareSync(password, user.password);
  if (!isMatch) return res.status(400).json({ error: 'Wrong password' });

  const token = jwt.sign({ id: user.id, name: user.name, email: user.email }, SECRET, { expiresIn: '7d' });
  res.json({ token, user: { id: user.id, name: user.name, email: user.email } });
});

// ─── PROJECT ROUTES ───────────────────────────────────────────────────────────

// GET all projects for logged-in user
app.get('/api/projects', requireLogin, (req, res) => {
  const projects = db.prepare(`
    SELECT p.*, pm.role as my_role FROM projects p
    JOIN project_members pm ON p.id = pm.project_id
    WHERE pm.user_id = ?
  `).all(req.user.id);
  res.json(projects);
});

// CREATE a project
app.post('/api/projects', requireLogin, (req, res) => {
  const { name, description } = req.body;
  if (!name) return res.status(400).json({ error: 'Project name required' });

  const result = db.prepare('INSERT INTO projects (name, description, admin_id) VALUES (?, ?, ?)').run(name, description, req.user.id);
  const projectId = result.lastInsertRowid;

  // Creator automatically becomes admin member
  db.prepare('INSERT INTO project_members (project_id, user_id, role) VALUES (?, ?, ?)').run(projectId, req.user.id, 'admin');

  res.json({ message: 'Project created', projectId });
});

// GET single project details
app.get('/api/projects/:id', requireLogin, (req, res) => {
  const project = db.prepare('SELECT * FROM projects WHERE id = ?').get(req.params.id);
  if (!project) return res.status(404).json({ error: 'Project not found' });

  const membership = db.prepare('SELECT * FROM project_members WHERE project_id = ? AND user_id = ?').get(req.params.id, req.user.id);
  if (!membership) return res.status(403).json({ error: 'Not a member of this project' });

  const members = db.prepare(`
    SELECT u.id, u.name, u.email, pm.role FROM users u
    JOIN project_members pm ON u.id = pm.user_id
    WHERE pm.project_id = ?
  `).all(req.params.id);

  res.json({ ...project, members, myRole: membership.role });
});

// DELETE a project (admin only)
app.delete('/api/projects/:id', requireLogin, (req, res) => {
  const membership = db.prepare('SELECT * FROM project_members WHERE project_id = ? AND user_id = ?').get(req.params.id, req.user.id);
  if (!membership || membership.role !== 'admin') return res.status(403).json({ error: 'Only admin can delete this project' });

  // Delete everything related to the project first
  db.prepare('DELETE FROM tasks WHERE project_id = ?').run(req.params.id);
  db.prepare('DELETE FROM project_members WHERE project_id = ?').run(req.params.id);
  db.prepare('DELETE FROM projects WHERE id = ?').run(req.params.id);

  res.json({ message: 'Project deleted' });
});

// ADD a member to project (admin only)
app.post('/api/projects/:id/members', requireLogin, (req, res) => {
  const { email } = req.body;

  const membership = db.prepare('SELECT * FROM project_members WHERE project_id = ? AND user_id = ?').get(req.params.id, req.user.id);
  if (!membership || membership.role !== 'admin') return res.status(403).json({ error: 'Only admin can add members' });

  const userToAdd = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!userToAdd) return res.status(404).json({ error: 'No user found with that email' });

  const existing = db.prepare('SELECT * FROM project_members WHERE project_id = ? AND user_id = ?').get(req.params.id, userToAdd.id);
  if (existing) return res.status(400).json({ error: 'User is already a member' });

  db.prepare('INSERT INTO project_members (project_id, user_id, role) VALUES (?, ?, ?)').run(req.params.id, userToAdd.id, 'member');
  res.json({ message: 'Member added' });
});

// REMOVE a member (admin only)
app.delete('/api/projects/:id/members/:userId', requireLogin, (req, res) => {
  const membership = db.prepare('SELECT * FROM project_members WHERE project_id = ? AND user_id = ?').get(req.params.id, req.user.id);
  if (!membership || membership.role !== 'admin') return res.status(403).json({ error: 'Only admin can remove members' });

  db.prepare('DELETE FROM project_members WHERE project_id = ? AND user_id = ?').run(req.params.id, req.params.userId);
  res.json({ message: 'Member removed' });
});

// ─── TASK ROUTES ──────────────────────────────────────────────────────────────

// GET all tasks for a project
app.get('/api/projects/:id/tasks', requireLogin, (req, res) => {
  const membership = db.prepare('SELECT * FROM project_members WHERE project_id = ? AND user_id = ?').get(req.params.id, req.user.id);
  if (!membership) return res.status(403).json({ error: 'Not a member' });

  const tasks = db.prepare(`
    SELECT t.*, u.name as assigned_name FROM tasks t
    LEFT JOIN users u ON t.assigned_to = u.id
    WHERE t.project_id = ?
    ORDER BY t.id DESC
  `).all(req.params.id);

  res.json(tasks);
});

// CREATE a task (admin only)
app.post('/api/projects/:id/tasks', requireLogin, (req, res) => {
  const membership = db.prepare('SELECT * FROM project_members WHERE project_id = ? AND user_id = ?').get(req.params.id, req.user.id);
  if (!membership || membership.role !== 'admin') return res.status(403).json({ error: 'Only admin can create tasks' });

  const { title, description, due_date, priority, assigned_to } = req.body;
  if (!title) return res.status(400).json({ error: 'Title is required' });

  const result = db.prepare(`
    INSERT INTO tasks (title, description, due_date, priority, assigned_to, project_id, created_by)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(title, description, due_date, priority || 'medium', assigned_to || null, req.params.id, req.user.id);

  res.json({ message: 'Task created', taskId: result.lastInsertRowid });
});

// UPDATE task (status for members, everything for admin)
app.patch('/api/tasks/:id', requireLogin, (req, res) => {
  const task = db.prepare('SELECT * FROM tasks WHERE id = ?').get(req.params.id);
  if (!task) return res.status(404).json({ error: 'Task not found' });

  const membership = db.prepare('SELECT * FROM project_members WHERE project_id = ? AND user_id = ?').get(task.project_id, req.user.id);
  if (!membership) return res.status(403).json({ error: 'Not a member' });

  // Members can only update tasks assigned to them
  if (membership.role === 'member' && task.assigned_to !== req.user.id)
    return res.status(403).json({ error: 'You can only update tasks assigned to you' });

  const { status, title, description, due_date, priority, assigned_to } = req.body;

  if (membership.role === 'member') {
    // Member can only change status
    db.prepare('UPDATE tasks SET status = ? WHERE id = ?').run(status, req.params.id);
  } else {
    // Admin can change everything
    db.prepare(`UPDATE tasks SET status = ?, title = ?, description = ?, due_date = ?, priority = ?, assigned_to = ? WHERE id = ?`)
      .run(
        status ?? task.status,
        title ?? task.title,
        description ?? task.description,
        due_date ?? task.due_date,
        priority ?? task.priority,
        assigned_to !== undefined ? assigned_to : task.assigned_to,
        req.params.id
      );
  }

  res.json({ message: 'Task updated' });
});

// DELETE a task (admin only)
app.delete('/api/tasks/:id', requireLogin, (req, res) => {
  const task = db.prepare('SELECT * FROM tasks WHERE id = ?').get(req.params.id);
  if (!task) return res.status(404).json({ error: 'Task not found' });

  const membership = db.prepare('SELECT * FROM project_members WHERE project_id = ? AND user_id = ?').get(task.project_id, req.user.id);
  if (!membership || membership.role !== 'admin') return res.status(403).json({ error: 'Only admin can delete tasks' });

  db.prepare('DELETE FROM tasks WHERE id = ?').run(req.params.id);
  res.json({ message: 'Task deleted' });
});

// ─── DASHBOARD ────────────────────────────────────────────────────────────────

app.get('/api/dashboard', requireLogin, (req, res) => {
  const today = new Date().toISOString().split('T')[0];

  const myProjects = db.prepare('SELECT project_id FROM project_members WHERE user_id = ?')
    .all(req.user.id).map(p => p.project_id);

  if (myProjects.length === 0) {
    return res.json({ total: 0, todo: 0, inProgress: 0, done: 0, overdue: 0, tasksByUser: [] });
  }

  const placeholders = myProjects.map(() => '?').join(',');

  // Every stat is strictly filtered to THIS user's assigned tasks only
  const total      = db.prepare(`SELECT COUNT(*) as c FROM tasks WHERE assigned_to = ?`).get(req.user.id).c;
  const todo       = db.prepare(`SELECT COUNT(*) as c FROM tasks WHERE assigned_to = ? AND status = 'todo'`).get(req.user.id).c;
  const inProgress = db.prepare(`SELECT COUNT(*) as c FROM tasks WHERE assigned_to = ? AND status = 'inprogress'`).get(req.user.id).c;
  const done       = db.prepare(`SELECT COUNT(*) as c FROM tasks WHERE assigned_to = ? AND status = 'done'`).get(req.user.id).c;
  const overdue    = db.prepare(`SELECT COUNT(*) as c FROM tasks WHERE assigned_to = ? AND due_date < ? AND status != 'done'`).get(req.user.id, today).c;

  // Tasks per member — scoped to projects this user is part of
  const tasksByUser = db.prepare(`
    SELECT u.name, COUNT(t.id) as count FROM tasks t
    JOIN users u ON t.assigned_to = u.id
    WHERE t.project_id IN (${placeholders})
    GROUP BY u.id, u.name
    ORDER BY count DESC
  `).all(...myProjects);

  res.json({ total, todo, inProgress, done, overdue, tasksByUser });
});

const PORT = process.env.PORT || 3000;

// Serve frontend for any non-API route
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, '../frontend', 'index.html'));
});


app.listen(PORT, () => console.log(`Server running on port ${PORT}`));