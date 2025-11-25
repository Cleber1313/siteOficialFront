const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcrypt');
const multer = require('multer');
const session = require('express-session');
const path = require('path');
require('dotenv').config();

const app = express();

// ==================== CONFIGURAÇÕES ====================
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use(session({
  secret: process.env.SESSION_SECRET || 'rapbr_secret_2025_super_forte',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 30 * 24 * 60 * 60 * 1000 } // 30 dias
}));

// Banco de dados
const pool = mysql.createPool({
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASS || '',
  database: process.env.DB_NAME || 'forum_rapbr',
  waitForConnections: true,
  connectionLimit: 10,
});

// Upload de arquivos (posts e perfil)
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, 'uploads/'),
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname);
    cb(null, Date.now() + '-' + Math.round(Math.random() * 1E9) + ext);
  }
});
const upload = multer({
  storage,
  limits: { fileSize: 15 * 1024 * 1024 }, // 15 MB
  fileFilter: (req, file, cb) => {
    const types = /jpeg|jpg|png|gif|mp4|webm|ogg/;
    const ext = path.extname(file.originalname).toLowerCase();
    if (types.test(ext)) cb(null, true);
    else cb(new Error('Tipo de arquivo não permitido'));
  }
});

// Pastas estáticas
app.use(express.static('frontend'));
app.use('/uploads', express.static('uploads'));

// Rota raiz
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'frontend', 'index.html')));

// ==================== API ====================

// Quem está logado?
app.get('/api/me', async (req, res) => {
  if (!req.session.userId) return res.json(null);
  const [rows] = await pool.execute(
    'SELECT id, username, full_name, email, bio, profile_pic, role FROM users WHERE id = ?',
    [req.session.userId]
  );
  res.json(rows[0] || null);
});

// Registro
app.post('/api/register', async (req, res) => {
  const { username, full_name, email, password, confirm_password } = req.body;
  if (password !== confirm_password) return res.json({ success: false, message: 'Senhas não coincidem' });

  try {
    const hash = await bcrypt.hash(password, 10);
    await pool.execute(
      'INSERT INTO users (username, full_name, email, password) VALUES (?, ?, ?, ?)',
      [username, full_name || null, email, hash]
    );
    res.json({ success: true, message: 'Conta criada com sucesso!' });
  } catch (e) {
    res.json({ success: false, message: 'Usuário ou e-mail já existe' });
  }
});

// Login
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  const [rows] = await pool.execute('SELECT * FROM users WHERE email = ?', [email]);
  if (!rows.length) return res.json({ success: false, message: 'E-mail ou senha incorretos' });

  const user = rows[0];
  const ok = await bcrypt.compare(password, user.password);
  if (!ok) return res.json({ success: false, message: 'E-mail ou senha incorretos' });

  req.session.userId = user.id;
  req.session.username = user.username;
  res.json({ success: true, message: `Bem-vindo, ${user.username}!` });
});

// Logout
app.post('/api/logout', (req, res) => {
  req.session.destroy();
  res.json({ success: true });
});

// Todos os posts (feed geral ou de um usuário)
app.get('/api/posts', async (req, res) => {
  const { username } = req.query;
  let sql = `
    SELECT p.*, u.username, u.profile_pic,
           (SELECT COUNT(*) FROM likes l WHERE l.post_id = p.id) AS likes,
           (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comments
    FROM posts p
    JOIN users u ON p.user_id = u.id
  `;
  const params = [];
  if (username) {
    sql += ' WHERE u.username = ?';
    params.push(username);
  }
  sql += ' ORDER BY p.created_at DESC LIMIT 100';

  const [posts] = await pool.execute(sql, params);

  // Verifica se o usuário logado curtiu
  for (let post of posts) {
    if (req.session.userId) {
      const [l] = await pool.execute('SELECT 1 FROM likes WHERE user_id = ? AND post_id = ?', [req.session.userId, post.id]);
      post.userLiked = l.length > 0;
    } else {
      post.userLiked = false;
    }
  }
  res.json(posts);
});

// Criar post
app.post('/api/posts', upload.single('media'), async (req, res) => {
  if (!req.session.userId) return res.status(401).json({ success: false });
  const { content } = req.body;
  const image = req.file ? '/uploads/' + req.file.filename : null;
  await pool.execute(
    'INSERT INTO posts (user_id, content, image) VALUES (?, ?, ?)',
    [req.session.userId, content, image]
  );
  res.json({ success: true });
});

// Curtir / descurtir
app.post('/api/posts/:id/like', async (req, res) => {
  if (!req.session.userId) return res.status(401).json({ success: false });
  const postId = req.params.id;
  const [exists] = await pool.execute('SELECT 1 FROM likes WHERE user_id = ? AND post_id = ?', [req.session.userId, postId]);

  if (exists.length) {
    await pool.execute('DELETE FROM likes WHERE user_id = ? AND post_id = ?', [req.session.userId, postId]);
    res.json({ action: 'unliked' });
  } else {
    await pool.execute('INSERT INTO likes (user_id, post_id) VALUES (?, ?)', [req.session.userId, postId]);
    res.json({ action: 'liked' });
  }
});

// Dados de um usuário específico (para perfil)
app.get('/api/user/:username', async (req, res) => {
  const [rows] = await pool.execute('SELECT * FROM users WHERE username = ?', [req.params.username]);
  res.json(rows[0] || null);
});

// Lista de membros (comunidade)
app.get('/api/users', async (req, res) => {
  const [users] = await pool.execute('SELECT username, profile_pic, bio FROM users WHERE role = "user" ORDER BY created_at DESC');
  const [mods] = await pool.execute('SELECT username, profile_pic, bio FROM users WHERE role IN ("moderator","admin") ORDER BY created_at DESC');
  res.json({ users, moderators: mods });
});

// Atualizar perfil
app.put('/api/profile', async (req, res) => {
  if (!req.session.userId) return res.status(401).json({ success: false });

  const { username, full_name, email, bio, profile_pic, password } = req.body;

  let sql = 'UPDATE users SET username=?, full_name=?, email=?, bio=?, profile_pic=?';
  const params = [username, full_name || null, email, bio || null, profile_pic || 'https://via.placeholder.com/150'];

  if (password && password.trim() !== '') {
    const hash = await bcrypt.hash(password, 10);
    sql += ', password=?';
    params.push(hash);
  }
  sql += ' WHERE id=?';
  params.push(req.session.userId);

  try {
    await pool.execute(sql, params);
    res.json({ success: true, message: 'Perfil atualizado com sucesso!' });
  } catch (e) {
    res.json({ success: false, message: 'Erro ao salvar (talvez username ou e-mail já exista)' });
  }
});

// ==================== INICIAR SERVIDOR ====================
const PORT = process.env.PORT || 3000;


// COMENTÁRIOS
app.get('/api/comments/:postId', async (req, res) => {
  const [rows] = await pool.execute(`
    SELECT c.*, u.username 
    FROM comments c 
    JOIN users u ON c.user_id = u.id 
    WHERE c.post_id = ? 
    ORDER BY c.created_at DESC`, [req.params.postId]);
  res.json(rows);
});

app.post('/api/comments', async (req, res) => {
  if (!req.session.userId) return res.status(401).json({success:false});
  const { post_id, content } = req.body;
  await pool.execute('INSERT INTO comments (post_id, user_id, content) VALUES (?,?,?)', 
    [post_id, req.session.userId, content]);
  res.json({success:true});
});

app.listen(PORT, () => {
  console.log(`Servidor rodando → http://localhost:${PORT}`);
  console.log(`Acesse o fórum: http://localhost:${PORT}`);
});