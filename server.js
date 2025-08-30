// server.js
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const app = express();

// Middlewares
app.use(cors());
app.use(express.json());

// Conectar a MongoDB
console.log('🔍 Intentando conectar a MongoDB...');
console.log('📍 URI configurada:', !!process.env.MONGODB_URI);

mongoose.connect(process.env.MONGODB_URI || 'mongodb://localhost:27017/canchas_deportivas')
  .then(() => {
    console.log('✅ Conexión exitosa a MongoDB Atlas');
    console.log('📊 Database:', mongoose.connection.name);
    console.log('🌐 Host:', mongoose.connection.host);
  })
  .catch((error) => {
    console.error('❌ ERROR DE CONEXIÓN:', error.message);
    console.error('🔍 ERROR COMPLETO:', error);
  });

// Eventos de conexión
mongoose.connection.on('connected', () => {
  console.log('🔗 Mongoose conectado a MongoDB');
});

mongoose.connection.on('error', (err) => {
  console.error('💥 Error de conexión:', err);
});

mongoose.connection.on('disconnected', () => {
  console.log('❌ Mongoose desconectado');
});

// Esquemas de MongoDB
const userSchema = new mongoose.Schema({
  nombre: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  telefono: { type: String, required: true },
  password: { type: String, required: true },
  rol: { type: String, enum: ['cliente', 'admin'], default: 'cliente' },
  fechaRegistro: { type: Date, default: Date.now }
});

const canchaSchema = new mongoose.Schema({
  nombre: { type: String, required: true },
  deporte: { type: String, required: true },
  ubicacion: { type: String, required: true },
  descripcion: String,
  precioPorHora: { type: Number, required: true },
  disponible: { type: Boolean, default: true },
  servicios: [String], // iluminacion, vestuarios, estacionamiento, etc.
  imagenes: [String],
  horarioApertura: { type: String, required: true }, // "06:00"
  horarioCierre: { type: String, required: true }, // "22:00"
  fechaCreacion: { type: Date, default: Date.now }
});

const reservaSchema = new mongoose.Schema({
  usuario: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  cancha: { type: mongoose.Schema.Types.ObjectId, ref: 'Cancha', required: true },
  fecha: { type: Date, required: true },
  horaInicio: { type: String, required: true }, // "14:00"
  horaFin: { type: String, required: true }, // "16:00"
  duracion: { type: Number, required: true }, // horas
  precioTotal: { type: Number, required: true },
  estado: { 
    type: String, 
    enum: ['pendiente', 'confirmada', 'cancelada', 'completada'], 
    default: 'pendiente' 
  },
  metodoPago: String,
  notas: String,
  fechaReserva: { type: Date, default: Date.now }
});

// Modelos
const User = mongoose.model('User', userSchema);
const Cancha = mongoose.model('Cancha', canchaSchema);
const Reserva = mongoose.model('Reserva', reservaSchema);

// Middleware de autenticación
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ message: 'Token de acceso requerido' });
  }

  jwt.verify(token, process.env.JWT_SECRET || 'secretkey123', (err, user) => {
    if (err) {
      return res.status(403).json({ message: 'Token inválido' });
    }
    req.user = user;
    next();
  });
};

// Middleware para verificar si es admin
const isAdmin = (req, res, next) => {
  if (req.user.rol !== 'admin') {
    return res.status(403).json({ message: 'Acceso denegado. Se requieren permisos de administrador' });
  }
  next();
};

// RUTAS DE AUTENTICACIÓN

// Registro de usuarios
app.post('/api/auth/register', async (req, res) => {
  try {
    const { nombre, email, telefono, password } = req.body;

    // Verificar si el usuario ya existe
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ message: 'El email ya está registrado' });
    }

    // Encriptar contraseña
    const saltRounds = 10;
    const hashedPassword = await bcrypt.hash(password, saltRounds);

    // Crear nuevo usuario
    const newUser = new User({
      nombre,
      email,
      telefono,
      password: hashedPassword
    });

    await newUser.save();

    // Generar token
    const token = jwt.sign(
      { userId: newUser._id, email: newUser.email, rol: newUser.rol },
      process.env.JWT_SECRET || 'secretkey123',
      { expiresIn: '24h' }
    );

    res.status(201).json({
      message: 'Usuario registrado exitosamente',
      token,
      user: {
        id: newUser._id,
        nombre: newUser.nombre,
        email: newUser.email,
        telefono: newUser.telefono,
        rol: newUser.rol
      }
    });
  } catch (error) {
    res.status(500).json({ message: 'Error en el servidor', error: error.message });
  }
});

// Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    // Buscar usuario
    const user = await User.findOne({ email });
    if (!user) {
      return res.status(400).json({ message: 'Credenciales inválidas' });
    }

    // Verificar contraseña
    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) {
      return res.status(400).json({ message: 'Credenciales inválidas' });
    }

    // Generar token
    const token = jwt.sign(
      { userId: user._id, email: user.email, rol: user.rol },
      process.env.JWT_SECRET || 'secretkey123',
      { expiresIn: '24h' }
    );

    res.json({
      message: 'Login exitoso',
      token,
      user: {
        id: user._id,
        nombre: user.nombre,
        email: user.email,
        telefono: user.telefono,
        rol: user.rol
      }
    });
  } catch (error) {
    res.status(500).json({ message: 'Error en el servidor', error: error.message });
  }
});

// RUTAS DE CANCHAS

// Obtener todas las canchas disponibles
app.get('/api/canchas', async (req, res) => {
  try {
    const { deporte, ubicacion, disponible = true } = req.query;
    
    let filtros = {};
    if (deporte) filtros.deporte = new RegExp(deporte, 'i');
    if (ubicacion) filtros.ubicacion = new RegExp(ubicacion, 'i');
    if (disponible !== undefined) filtros.disponible = disponible === 'true';

    const canchas = await Cancha.find(filtros);
    res.json(canchas);
  } catch (error) {
    res.status(500).json({ message: 'Error al obtener canchas', error: error.message });
  }
});

// Obtener cancha específica
app.get('/api/canchas/:id', async (req, res) => {
  try {
    const cancha = await Cancha.findById(req.params.id);
    if (!cancha) {
      return res.status(404).json({ message: 'Cancha no encontrada' });
    }
    res.json(cancha);
  } catch (error) {
    res.status(500).json({ message: 'Error al obtener cancha', error: error.message });
  }
});

// Crear nueva cancha (solo admin)
app.post('/api/canchas', authenticateToken, isAdmin, async (req, res) => {
  try {
    const nuevaCancha = new Cancha(req.body);
    await nuevaCancha.save();
    res.status(201).json({ message: 'Cancha creada exitosamente', cancha: nuevaCancha });
  } catch (error) {
    res.status(500).json({ message: 'Error al crear cancha', error: error.message });
  }
});

// Actualizar cancha (solo admin)
app.put('/api/canchas/:id', authenticateToken, isAdmin, async (req, res) => {
  try {
    const cancha = await Cancha.findByIdAndUpdate(req.params.id, req.body, { new: true });
    if (!cancha) {
      return res.status(404).json({ message: 'Cancha no encontrada' });
    }
    res.json({ message: 'Cancha actualizada exitosamente', cancha });
  } catch (error) {
    res.status(500).json({ message: 'Error al actualizar cancha', error: error.message });
  }
});

// Eliminar cancha (solo admin)
app.delete('/api/canchas/:id', authenticateToken, isAdmin, async (req, res) => {
  try {
    const cancha = await Cancha.findByIdAndDelete(req.params.id);
    if (!cancha) {
      return res.status(404).json({ message: 'Cancha no encontrada' });
    }
    res.json({ message: 'Cancha eliminada exitosamente' });
  } catch (error) {
    res.status(500).json({ message: 'Error al eliminar cancha', error: error.message });
  }
});

// RUTAS DE RESERVAS

// Crear nueva reserva
app.post('/api/reservas', authenticateToken, async (req, res) => {
  try {
    const { canchaId, fecha, horaInicio, horaFin, duracion, notas } = req.body;

    // Verificar que la cancha existe
    const cancha = await Cancha.findById(canchaId);
    if (!cancha) {
      return res.status(404).json({ message: 'Cancha no encontrada' });
    }

    // Verificar disponibilidad
    const fechaReserva = new Date(fecha);
    const reservasExistentes = await Reserva.find({
      cancha: canchaId,
      fecha: fechaReserva,
      estado: { $in: ['pendiente', 'confirmada'] },
      $or: [
        { horaInicio: { $lt: horaFin }, horaFin: { $gt: horaInicio } }
      ]
    });

    if (reservasExistentes.length > 0) {
      return res.status(400).json({ message: 'La cancha no está disponible en ese horario' });
    }

    // Calcular precio total
    const precioTotal = cancha.precioPorHora * duracion;

    // Crear reserva
    const nuevaReserva = new Reserva({
      usuario: req.user.userId,
      cancha: canchaId,
      fecha: fechaReserva,
      horaInicio,
      horaFin,
      duracion,
      precioTotal,
      notas
    });

    await nuevaReserva.save();
    await nuevaReserva.populate(['usuario', 'cancha']);

    res.status(201).json({ 
      message: 'Reserva creada exitosamente', 
      reserva: nuevaReserva 
    });
  } catch (error) {
    res.status(500).json({ message: 'Error al crear reserva', error: error.message });
  }
});

// Obtener reservas del usuario autenticado
app.get('/api/reservas/mis-reservas', authenticateToken, async (req, res) => {
  try {
    const reservas = await Reserva.find({ usuario: req.user.userId })
      .populate('cancha')
      .sort({ fechaReserva: -1 });
    
    res.json(reservas);
  } catch (error) {
    res.status(500).json({ message: 'Error al obtener reservas', error: error.message });
  }
});

// Obtener todas las reservas (solo admin)
app.get('/api/reservas', authenticateToken, isAdmin, async (req, res) => {
  try {
    const { estado, fecha } = req.query;
    
    let filtros = {};
    if (estado) filtros.estado = estado;
    if (fecha) filtros.fecha = new Date(fecha);

    const reservas = await Reserva.find(filtros)
      .populate(['usuario', 'cancha'])
      .sort({ fechaReserva: -1 });
    
    res.json(reservas);
  } catch (error) {
    res.status(500).json({ message: 'Error al obtener reservas', error: error.message });
  }
});

// Actualizar estado de reserva
app.put('/api/reservas/:id/estado', authenticateToken, async (req, res) => {
  try {
    const { estado } = req.body;
    const reservaId = req.params.id;

    const reserva = await Reserva.findById(reservaId);
    if (!reserva) {
      return res.status(404).json({ message: 'Reserva no encontrada' });
    }

    // Solo el usuario propietario o admin pueden modificar
    if (reserva.usuario.toString() !== req.user.userId && req.user.rol !== 'admin') {
      return res.status(403).json({ message: 'No tienes permisos para modificar esta reserva' });
    }

    reserva.estado = estado;
    await reserva.save();

    res.json({ message: 'Estado de reserva actualizado', reserva });
  } catch (error) {
    res.status(500).json({ message: 'Error al actualizar reserva', error: error.message });
  }
});

// Cancelar reserva
app.delete('/api/reservas/:id', authenticateToken, async (req, res) => {
  try {
    const reservaId = req.params.id;
    const reserva = await Reserva.findById(reservaId);

    if (!reserva) {
      return res.status(404).json({ message: 'Reserva no encontrada' });
    }

    // Solo el usuario propietario o admin pueden cancelar
    if (reserva.usuario.toString() !== req.user.userId && req.user.rol !== 'admin') {
      return res.status(403).json({ message: 'No tienes permisos para cancelar esta reserva' });
    }

    reserva.estado = 'cancelada';
    await reserva.save();

    res.json({ message: 'Reserva cancelada exitosamente' });
  } catch (error) {
    res.status(500).json({ message: 'Error al cancelar reserva', error: error.message });
  }
});

// Verificar disponibilidad de cancha
app.get('/api/canchas/:id/disponibilidad', async (req, res) => {
  try {
    const { fecha } = req.query;
    const canchaId = req.params.id;

    if (!fecha) {
      return res.status(400).json({ message: 'Fecha es requerida' });
    }

    const cancha = await Cancha.findById(canchaId);
    if (!cancha) {
      return res.status(404).json({ message: 'Cancha no encontrada' });
    }

    const fechaConsulta = new Date(fecha);
    const reservas = await Reserva.find({
      cancha: canchaId,
      fecha: fechaConsulta,
      estado: { $in: ['pendiente', 'confirmada'] }
    });

    // Generar horarios disponibles
    const horariosOcupados = reservas.map(r => ({
      inicio: r.horaInicio,
      fin: r.horaFin
    }));

    res.json({
      cancha: cancha.nombre,
      fecha: fechaConsulta,
      horarioApertura: cancha.horarioApertura,
      horarioCierre: cancha.horarioCierre,
      horariosOcupados
    });
  } catch (error) {
    res.status(500).json({ message: 'Error al verificar disponibilidad', error: error.message });
  }
});

// Ruta de salud
app.get('/api/health', (req, res) => {
  res.json({ status: 'OK', timestamp: new Date().toISOString() });
});

// Manejo de errores 404
app.use('*', (req, res) => {
  res.status(404).json({ message: 'Ruta no encontrada' });
});

// Iniciar servidor
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Servidor ejecutándose en puerto ${PORT}`);
});