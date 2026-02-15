import express from 'express';
import session from 'express-session';
import bcrypt from 'bcrypt';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';
import Datastore from 'nedb';
import util from 'util';
util.isDate   = util.types.isDate;
util.isRegExp = util.types.isRegExp;

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();

// ensure ./db folder exists
const dbDir = path.join(__dirname, 'db');
if (!fs.existsSync(dbDir)) fs.mkdirSync(dbDir);

// load NeDB files
const usersDB = new Datastore({ filename: path.join(dbDir, 'users.db'), autoload: true });

// 1) enforce unique usernames
usersDB.ensureIndex({ fieldName: 'username', unique: true }, err => {
  if (err) console.error('Failed to set unique index on username:', err);
});

const fuelDB  = new Datastore({ filename: path.join(dbDir, 'fuel_logs.db'), autoload: true });

// --- MVP: QA Results DB ---
const qaResultsDB = new Datastore({ filename: path.join(dbDir, 'qa_results.db'), autoload: true });

app.use(express.urlencoded({ extended: false }));
app.use(express.json());
app.use(session({ secret: 'mysecret', resave: false, saveUninitialized: false }));
app.use(express.static(path.join(__dirname, 'public')));

function ensureAuth(req, res, next) {
  req.session.user ? next() : res.redirect('/login');
}

function redirectIfLoggedIn(req, res, next) {
  req.session.user ? res.redirect('/dashboard') : next();
}

// page routes
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public/index.html')));
app.get('/register', redirectIfLoggedIn, (req, res) => res.sendFile(path.join(__dirname, 'public/register.html')));
app.get('/login', redirectIfLoggedIn, (req, res) => res.sendFile(path.join(__dirname, 'public/login.html')));
app.get('/dashboard', ensureAuth, (req, res) => res.sendFile(path.join(__dirname, 'public/dashboard.html')));
app.get('/new-log', ensureAuth, (req, res) => res.sendFile(path.join(__dirname, 'public/new-log.html')));
app.get('/edit-log', ensureAuth, (req, res) => res.sendFile(path.join(__dirname, 'public/edit-log.html')));
app.get('/stats', ensureAuth, (req, res) => res.sendFile(path.join(__dirname, 'public/stats.html')));
app.get('/logout', (req, res) => { req.session.destroy(); res.redirect('/login'); });

// 2) registration handler
app.post('/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.send('Username and password are both required.');
  }

  try {
    const hash = await bcrypt.hash(password, 10);
    usersDB.insert({ username, password: hash }, (err, newUser) => {
      if (err) {
        console.error('DB insert error:', err);
        // check for unique‐index violation
        if (err.errorType === 'uniqueViolated') {
          return res.send('That username is already taken.');
        }
        return res.send('Database error—please check server logs.');
      }
      console.log('Registered new user:', newUser.username);
      res.redirect('/login');
    });
  } catch (e) {
    console.error('Hashing or unexpected error:', e);
    res.send('Server error—see console.');
  }
});

// login handler (unchanged)
app.post('/login', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.send('Username & password are required.');
  }

  usersDB.findOne({ username }, async (err, user) => {
    if (err) {
      console.error('DB find error:', err);
      return res.send('Database error.');
    }
    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.send('Invalid credentials.');
    }
    req.session.user = user.username;
    res.redirect('/dashboard');
  });
});

// 8) Fuel-log REST API (example)
app.get('/api/fuel-logs', ensureAuth, (req, res) =>
  fuelDB.find({ username: req.session.user }, (e, docs) => res.json(docs))
);

app.post('/api/fuel-logs', ensureAuth, (req, res) => {
  const { carName, amount, pricePerUnit, mileage, datetime } = req.body;
  fuelDB.insert({
    username: req.session.user,
    carName,
    amount: parseFloat(amount),
    pricePerUnit: parseFloat(pricePerUnit),
    mileage: parseFloat(mileage),
    datetime
  }, (err, doc) => err ? res.status(500).send('Insert error') : res.json(doc));
});

// Update a fuel log
app.put('/api/fuel-logs/:id', ensureAuth, (req, res) => {
  const { carName, amount, pricePerUnit, mileage, datetime } = req.body;
  fuelDB.update(
    { _id: req.params.id, username: req.session.user }, 
    { $set: {
      carName,
      amount: parseFloat(amount),
      pricePerUnit: parseFloat(pricePerUnit),
      mileage: parseFloat(mileage),
      datetime
    } },
    {},
    (err, num) => err ? res.status(500).send('Update error') : res.json({ updated: num })
  );
});

// Delete a fuel log
app.delete('/api/fuel-logs/:id', ensureAuth, (req, res) => {
  fuelDB.remove({ _id: req.params.id, username: req.session.user }, {}, (err, num) =>
    err ? res.status(500).send('Delete error') : res.json({ deleted: num })
  );
});

// --- MVP: QA Pipeline Integration ---
// API endpoint for QA pipeline to POST results (e.g., from GitHub Actions)
// Example payload: { pipeline: 'github-actions', runId: '123', status: 'failed', tests: [{name, status, reason}], metadata: {...} }
app.post('/api/qa-results', (req, res) => {
  const { pipeline, runId, status, tests, metadata } = req.body;
  if (!pipeline || !runId || !status) {
    return res.status(400).json({ error: 'Missing required fields' });
  }
  const qaDoc = {
    pipeline,
    runId,
    status,
    tests: Array.isArray(tests) ? tests : [],
    metadata: metadata || {},
    receivedAt: new Date().toISOString()
  };
  qaResultsDB.insert(qaDoc, (err, doc) => {
    if (err) {
      console.error('QA result insert error:', err);
      return res.status(500).json({ error: 'DB error' });
    }
    // Log integration usage
    console.log(`[QA-INTEGRATION] Received QA result from ${pipeline} run ${runId} (status: ${status})`);
    res.json({ ok: true });
  });
});

// API for PMs to get actionable insights from latest QA run
app.get('/api/qa-insights', ensureAuth, (req, res) => {
  // For MVP: get latest QA run, map to simple suggestions
  qaResultsDB.find({}).sort({ receivedAt: -1 }).limit(1).exec((err, docs) => {
    if (err || !docs.length) return res.json({ insights: [], explanation: 'No QA data available.' });
    const qa = docs[0];
    let insights = [];
    let explanation = '';
    if (qa.status === 'failed') {
      const failedTests = (qa.tests || []).filter(t => t.status === 'failed');
      if (failedTests.length) {
        insights.push('Investigate failed tests: ' + failedTests.map(t => t.name).join(', '));
        explanation = `The latest QA pipeline (${qa.pipeline}) run failed. ${failedTests.length} test(s) failed.`;
      } else {
        insights.push('Pipeline failed, but no individual test failures reported.');
        explanation = `The QA pipeline failed without specific test failures.`;
      }
    } else if (qa.status === 'passed') {
      insights.push('All QA checks passed. Ready for next decision point.');
      explanation = `The latest QA pipeline (${qa.pipeline}) run passed.`;
    } else {
      insights.push('QA pipeline status: ' + qa.status);
      explanation = `The latest QA pipeline (${qa.pipeline}) run has status: ${qa.status}.`;
    }
    // Log surfaced recommendation
    console.log(`[QA-INSIGHT] PM viewed insights for QA run ${qa.runId}`);
    res.json({ insights, explanation, qa });
  });
});

// --- END MVP QA Integration ---

// Start server
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log('Server running on http://localhost:' + PORT);
});
