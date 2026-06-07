const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuid } = require('uuid');
const low = require('lowdb');
const FileSync = require('lowdb/adapters/FileSync');
const path = require('path');
const fs = require('fs');

// ── DB setup ─────────────────────────────────────────────────
const dbDir = path.join(__dirname, '../data');
if (!fs.existsSync(dbDir)) fs.mkdirSync(dbDir, { recursive: true });

const adapter = new FileSync(path.join(dbDir, 'db.json'));
const db = low(adapter);

db.defaults({
  users: [],
  routes: [],
  waypoints: [],
  deliveries: [],
  sessions: []
}).write();

// ── App setup ─────────────────────────────────────────────────
const app = express();
const PORT = process.env.PORT || 3001;
const JWT_SECRET = process.env.JWT_SECRET || 'pathtracer-secret-key-2025';

app.use(cors({ origin: '*' }));
app.use(express.json({ limit: '10mb' }));
app.use(express.static(path.join(__dirname, '../public')));

// ── Auth middleware ────────────────────────────────────────────
function authMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const decoded = jwt.verify(auth.slice(7), JWT_SECRET);
    req.user = decoded;
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
}

// ══════════════════════════════════════════════════════════════
//  AUTH ROUTES
// ══════════════════════════════════════════════════════════════

// POST /api/auth/register
app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, email, password, role = 'tourist' } = req.body;
    if (!username || !email || !password)
      return res.status(400).json({ error: 'username, email and password required' });

    const exists = db.get('users').find({ email }).value();
    if (exists) return res.status(409).json({ error: 'Email already registered' });

    const hash = await bcrypt.hash(password, 10);
    const user = { id: uuid(), username, email, password: hash, role, createdAt: new Date().toISOString() };
    db.get('users').push(user).write();

    const token = jwt.sign({ id: user.id, username, email, role }, JWT_SECRET, { expiresIn: '30d' });
    res.status(201).json({ token, user: { id: user.id, username, email, role } });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// POST /api/auth/login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = db.get('users').find({ email }).value();
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });

    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(401).json({ error: 'Invalid credentials' });

    const token = jwt.sign({ id: user.id, username: user.username, email, role: user.role }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: { id: user.id, username: user.username, email, role: user.role } });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// GET /api/auth/me
app.get('/api/auth/me', authMiddleware, (req, res) => {
  const user = db.get('users').find({ id: req.user.id }).value();
  if (!user) return res.status(404).json({ error: 'User not found' });
  res.json({ id: user.id, username: user.username, email: user.email, role: user.role });
});

// ══════════════════════════════════════════════════════════════
//  ROUTES (saved paths)
// ══════════════════════════════════════════════════════════════

// GET /api/routes — get all routes for current user
app.get('/api/routes', authMiddleware, (req, res) => {
  const routes = db.get('routes')
    .filter({ userId: req.user.id })
    .orderBy('createdAt', 'desc')
    .value();
  // Don't send full coords in list (perf)
  const list = routes.map(r => ({
    id: r.id, name: r.name, dist: r.dist, elapsed: r.elapsed,
    avgSpeed: r.avgSpeed, maxSpeed: r.maxSpeed,
    waypointCount: (r.waypoints || []).length,
    coordCount: (r.coords || []).length,
    createdAt: r.createdAt, tags: r.tags || []
  }));
  res.json(list);
});

// GET /api/routes/:id — get single route with full coords
app.get('/api/routes/:id', authMiddleware, (req, res) => {
  const route = db.get('routes').find({ id: req.params.id, userId: req.user.id }).value();
  if (!route) return res.status(404).json({ error: 'Route not found' });
  res.json(route);
});

// POST /api/routes — save a new route
app.post('/api/routes', authMiddleware, (req, res) => {
  try {
    const { name, coords, waypoints, dist, elapsed, avgSpeed, maxSpeed, tags } = req.body;
    if (!name || !coords || coords.length < 2)
      return res.status(400).json({ error: 'name and at least 2 coords required' });

    const route = {
      id: uuid(),
      userId: req.user.id,
      name, coords, waypoints: waypoints || [],
      dist: dist || 0, elapsed: elapsed || 0,
      avgSpeed: avgSpeed || 0, maxSpeed: maxSpeed || 0,
      tags: tags || [],
      createdAt: new Date().toISOString()
    };
    db.get('routes').push(route).write();
    res.status(201).json({ id: route.id, name: route.name, createdAt: route.createdAt });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// PUT /api/routes/:id — update route name/tags
app.put('/api/routes/:id', authMiddleware, (req, res) => {
  const route = db.get('routes').find({ id: req.params.id, userId: req.user.id });
  if (!route.value()) return res.status(404).json({ error: 'Route not found' });
  const { name, tags } = req.body;
  const updates = {};
  if (name) updates.name = name;
  if (tags) updates.tags = tags;
  route.assign(updates).write();
  res.json({ ok: true });
});

// DELETE /api/routes/:id
app.delete('/api/routes/:id', authMiddleware, (req, res) => {
  const exists = db.get('routes').find({ id: req.params.id, userId: req.user.id }).value();
  if (!exists) return res.status(404).json({ error: 'Route not found' });
  db.get('routes').remove({ id: req.params.id }).write();
  res.json({ ok: true });
});

// ══════════════════════════════════════════════════════════════
//  WAYPOINTS
// ══════════════════════════════════════════════════════════════

// GET /api/routes/:routeId/waypoints
app.get('/api/routes/:routeId/waypoints', authMiddleware, (req, res) => {
  const route = db.get('routes').find({ id: req.params.routeId, userId: req.user.id }).value();
  if (!route) return res.status(404).json({ error: 'Route not found' });
  res.json(route.waypoints || []);
});

// POST /api/routes/:routeId/waypoints — add a waypoint to existing route
app.post('/api/routes/:routeId/waypoints', authMiddleware, (req, res) => {
  const route = db.get('routes').find({ id: req.params.routeId, userId: req.user.id });
  if (!route.value()) return res.status(404).json({ error: 'Route not found' });
  const { name, lat, lng } = req.body;
  if (!name || lat == null || lng == null) return res.status(400).json({ error: 'name, lat, lng required' });
  const wp = { id: uuid(), name, lat, lng, createdAt: new Date().toISOString() };
  const wps = route.value().waypoints || [];
  route.assign({ waypoints: [...wps, wp] }).write();
  res.status(201).json(wp);
});

// ══════════════════════════════════════════════════════════════
//  DELIVERY SESSIONS
// ══════════════════════════════════════════════════════════════

// GET /api/deliveries
app.get('/api/deliveries', authMiddleware, (req, res) => {
  const deliveries = db.get('deliveries')
    .filter({ userId: req.user.id })
    .orderBy('createdAt', 'desc')
    .value();
  res.json(deliveries);
});

// POST /api/deliveries — create new delivery session
app.post('/api/deliveries', authMiddleware, (req, res) => {
  const { name, stops } = req.body;
  if (!stops || !stops.length) return res.status(400).json({ error: 'stops array required' });
  const delivery = {
    id: uuid(),
    userId: req.user.id,
    name: name || `Delivery ${new Date().toLocaleDateString()}`,
    stops: stops.map((s, i) => ({ id: uuid(), order: i, name: s.name, done: false, lat: null, lng: null, doneAt: null })),
    status: 'active',
    routeId: null,
    createdAt: new Date().toISOString(),
    completedAt: null
  };
  db.get('deliveries').push(delivery).write();
  res.status(201).json(delivery);
});

// PATCH /api/deliveries/:id/stops/:stopId — mark stop done
app.patch('/api/deliveries/:id/stops/:stopId', authMiddleware, (req, res) => {
  const delivery = db.get('deliveries').find({ id: req.params.id, userId: req.user.id });
  if (!delivery.value()) return res.status(404).json({ error: 'Delivery not found' });
  const { lat, lng } = req.body;
  const stops = delivery.value().stops.map(s => {
    if (s.id === req.params.stopId) return { ...s, done: true, lat, lng, doneAt: new Date().toISOString() };
    return s;
  });
  const allDone = stops.every(s => s.done);
  delivery.assign({ stops, status: allDone ? 'completed' : 'active', completedAt: allDone ? new Date().toISOString() : null }).write();
  res.json({ ok: true, allDone });
});

// PATCH /api/deliveries/:id/complete — finish and attach route
app.patch('/api/deliveries/:id/complete', authMiddleware, (req, res) => {
  const delivery = db.get('deliveries').find({ id: req.params.id, userId: req.user.id });
  if (!delivery.value()) return res.status(404).json({ error: 'Delivery not found' });
  const { routeId } = req.body;
  delivery.assign({ status: 'completed', routeId, completedAt: new Date().toISOString() }).write();
  res.json({ ok: true });
});

// ══════════════════════════════════════════════════════════════
//  STATS
// ══════════════════════════════════════════════════════════════

// GET /api/stats — user summary
app.get('/api/stats', authMiddleware, (req, res) => {
  const routes = db.get('routes').filter({ userId: req.user.id }).value();
  const deliveries = db.get('deliveries').filter({ userId: req.user.id }).value();
  const totalDist = routes.reduce((s, r) => s + (r.dist || 0), 0);
  const totalTime = routes.reduce((s, r) => s + (r.elapsed || 0), 0);
  const avgSpeed = routes.length ? routes.reduce((s, r) => s + (r.avgSpeed || 0), 0) / routes.length : 0;
  const maxSpeed = routes.reduce((m, r) => Math.max(m, r.maxSpeed || 0), 0);
  const completedDeliveries = deliveries.filter(d => d.status === 'completed').length;
  res.json({
    totalRoutes: routes.length,
    totalDistKm: parseFloat(totalDist.toFixed(2)),
    totalTimeSeconds: Math.round(totalTime),
    avgSpeedKmh: parseFloat(avgSpeed.toFixed(1)),
    maxSpeedKmh: parseFloat(maxSpeed.toFixed(1)),
    totalDeliveries: deliveries.length,
    completedDeliveries
  });
});

// ══════════════════════════════════════════════════════════════
//  HEALTH
// ══════════════════════════════════════════════════════════════
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', uptime: process.uptime(), timestamp: new Date().toISOString() });
});

// Serve frontend for all other routes
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, '../public/index.html'));
});

app.listen(PORT, () => {
  console.log(`\n🟢 PathTracer API running at http://localhost:${PORT}`);
  console.log(`   API endpoints: http://localhost:${PORT}/api/health\n`);
});
