require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const pool = require('./db');
const { verifyGoogleToken, verifyFacebookToken } = require('./oauthProviders');

const app = express();
app.use(cors());
app.use(express.json());

const JWT_SECRET = process.env.JWT_SECRET;
const SALT_ROUNDS = 10;

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function signToken(user) {
  return jwt.sign({ userId: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
}

// ===================== Email / password signup & login =====================

app.post('/api/signup', async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({ success: false, message: 'Name, email, and password are required.' });
    }
    if (!isValidEmail(email)) {
      return res.status(400).json({ success: false, message: 'Please enter a valid email address.' });
    }
    if (password.length < 6) {
      return res.status(400).json({ success: false, message: 'Password must be at least 6 characters.' });
    }

    const [existing] = await pool.query('SELECT id FROM users WHERE email = ?', [email]);
    if (existing.length > 0) {
      return res.status(409).json({ success: false, message: 'An account with this email already exists.' });
    }

    const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);

    const [result] = await pool.query(
      'INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)',
      [name, email, passwordHash]
    );

    const token = signToken({ id: result.insertId, email });

    res.json({
      success: true,
      token,
      user: { id: result.insertId, name, email },
    });
  } catch (err) {
    console.error('Signup error:', err);
    res.status(500).json({ success: false, message: 'Something went wrong. Please try again.' });
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ success: false, message: 'Email and password are required.' });
    }

    const [rows] = await pool.query('SELECT * FROM users WHERE email = ?', [email]);
    if (rows.length === 0) {
      return res.status(401).json({ success: false, message: 'Invalid email or password.' });
    }

    const user = rows[0];

    if (!user.password_hash) {
      // Account exists but was created via Google/Facebook only — no password set.
      return res.status(401).json({
        success: false,
        message: 'This account uses social sign-in. Please continue with Google or Facebook.',
      });
    }

    const match = await bcrypt.compare(password, user.password_hash);
    if (!match) {
      return res.status(401).json({ success: false, message: 'Invalid email or password.' });
    }

    const token = signToken(user);

    res.json({
      success: true,
      token,
      user: { id: user.id, name: user.name, email: user.email },
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ success: false, message: 'Something went wrong. Please try again.' });
  }
});

// ===================== OAuth: Google & Facebook =====================
//
// Finds a user already linked to this provider account, links an existing
// email/password account with a matching email, or creates a brand-new user.
async function findOrCreateOAuthUser({ provider, providerId, email, name }) {
  // 1. Already linked to this provider account?
  const [byProvider] = await pool.query(
    'SELECT * FROM users WHERE oauth_provider = ? AND oauth_id = ?',
    [provider, providerId]
  );
  if (byProvider.length > 0) return byProvider[0];

  // 2. Existing account with the same email (e.g. signed up with a password
  //    first)? Link this OAuth identity to it instead of creating a duplicate.
  if (email) {
    const [byEmail] = await pool.query('SELECT * FROM users WHERE email = ?', [email]);
    if (byEmail.length > 0) {
      await pool.query(
        'UPDATE users SET oauth_provider = ?, oauth_id = ? WHERE id = ?',
        [provider, providerId, byEmail[0].id]
      );
      return { ...byEmail[0], oauth_provider: provider, oauth_id: providerId };
    }
  }

  // 3. Brand new user, no password (they signed up purely via OAuth).
  const [result] = await pool.query(
    'INSERT INTO users (name, email, password_hash, oauth_provider, oauth_id) VALUES (?, ?, NULL, ?, ?)',
    [name, email, provider, providerId]
  );
  return { id: result.insertId, name, email };
}

app.post('/api/auth/google', async (req, res) => {
  try {
    const { idToken } = req.body;
    if (!idToken) {
      return res.status(400).json({ success: false, message: 'Missing idToken.' });
    }

    const { providerId, email, name } = await verifyGoogleToken(idToken);
    const user = await findOrCreateOAuthUser({ provider: 'google', providerId, email, name });
    const token = signToken(user);

    res.json({ success: true, token, user: { id: user.id, name: user.name, email: user.email } });
  } catch (err) {
    console.error('Google auth error:', err);
    res.status(401).json({ success: false, message: 'Google sign-in failed. Please try again.' });
  }
});

app.post('/api/auth/facebook', async (req, res) => {
  try {
    const { accessToken } = req.body;
    if (!accessToken) {
      return res.status(400).json({ success: false, message: 'Missing accessToken.' });
    }

    const { providerId, email, name } = await verifyFacebookToken(accessToken);
    const user = await findOrCreateOAuthUser({ provider: 'facebook', providerId, email, name });
    const token = signToken(user);

    res.json({ success: true, token, user: { id: user.id, name: user.name, email: user.email } });
  } catch (err) {
    console.error('Facebook auth error:', err);
    res.status(401).json({ success: false, message: 'Facebook sign-in failed. Please try again.' });
  }
});

// ===================== Session check =====================

function requireAuth(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ success: false, message: 'Not authenticated.' });
  }
  const token = header.split(' ')[1];
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (err) {
    return res.status(401).json({ success: false, message: 'Session expired, please log in again.' });
  }
}

app.get('/api/me', requireAuth, async (req, res) => {
  const [rows] = await pool.query(
    'SELECT id, name, email, oauth_provider, created_at FROM users WHERE id = ?',
    [req.user.userId]
  );
  if (rows.length === 0) return res.status(404).json({ success: false, message: 'User not found.' });
  res.json({ success: true, user: rows[0] });
});

// ===================== Jobs =====================

// Create a new job posting
app.post('/api/jobs', requireAuth, async (req, res) => {
  try {
    const { title, category, description, location, budget, scheduled_at } = req.body;

    if (!title || !category) {
      return res.status(400).json({ success: false, message: 'Title and category are required.' });
    }

    const [result] = await pool.query(
      'INSERT INTO jobs (user_id, title, category, description, location, budget, scheduled_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
      [req.user.userId, title, category, description || null, location || null, budget || null, scheduled_at || null]
    );

    res.json({ success: true, jobId: result.insertId });
  } catch (err) {
    console.error('Create job error:', err);
    res.status(500).json({ success: false, message: 'Something went wrong. Please try again.' });
  }
});

// Get all open jobs (for workers to see as "incoming requests")
app.get('/api/jobs', async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT jobs.*, users.name AS poster_name 
       FROM jobs 
       JOIN users ON jobs.user_id = users.id 
       WHERE jobs.status = 'open' 
       ORDER BY jobs.created_at DESC`
    );
    res.json({ success: true, jobs: rows });
  } catch (err) {
    console.error('Fetch jobs error:', err);
    res.status(500).json({ success: false, message: 'Something went wrong.' });
  }
});

// Get jobs posted by the logged-in user
app.get('/api/jobs/mine', requireAuth, async (req, res) => {
  try {
    const [rows] = await pool.query(
      'SELECT * FROM jobs WHERE user_id = ? ORDER BY created_at DESC',
      [req.user.userId]
    );
    res.json({ success: true, jobs: rows });
  } catch (err) {
    console.error('Fetch my jobs error:', err);
    res.status(500).json({ success: false, message: 'Something went wrong.' });
  }
});

const PORT = process.env.PORT || 4000;
app.listen(PORT, () => console.log(`Kam API running on http://localhost:${PORT}`));