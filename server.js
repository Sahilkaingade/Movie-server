import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

const app = express();
app.use(cors({ origin: ['http://localhost:5173', 'https://explorer-movie.vercel.app'] }));
app.use(express.json());

const User = mongoose.model('User', new mongoose.Schema({
  username: { type: String, required: true, unique: true },
  password: { type: String, required: true },
}));

app.post('/api/register', async (req, res) => {
  const { username, password } = req.body ?? {};
  if (typeof username !== 'string' || typeof password !== 'string' || !username || password.length < 6)
    return res.status(400).json({ message: 'Enter a username and a password of 6+ characters' });

  if (await User.findOne({ username }))
    return res.status(409).json({ message: 'Username already taken' });

  await User.create({ username, password: await bcrypt.hash(password, 10) });
  res.status(201).json({ message: 'Account created' });
});

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body ?? {};
  if (typeof username !== 'string' || typeof password !== 'string')
    return res.status(400).json({ message: 'Enter username and password' });

  const user = await User.findOne({ username });
  if (!user || !(await bcrypt.compare(password, user.password)))
    return res.status(401).json({ message: 'Wrong username or password' });

  const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, { expiresIn: '1d' });
  res.json({ token, username });
});

await mongoose.connect(process.env.MONGODB_URI);
console.log('MongoDB connected');

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server on port ${PORT}`));