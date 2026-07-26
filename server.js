/**
 * Dojo Olimpo - Backend Server
 * Node.js + Express para API de reservas y servir archivos estáticos
 * 
 * 🔒 SEGURIDAD: Configurado según FGF Digital Security Checklist
 * Versión: 2026-07-25
 */

require('dotenv').config();
const express = require('express');
const path = require('path');
const cors = require('cors');
const fs = require('fs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { v4: uuidv4 } = require('uuid');
const Joi = require('joi');

const app = express();
const PORT = process.env.PORT || 3333;

// ═══════════════════════════════════════════════════════════════
// 🔒 MIDDLEWARE DE SEGURIDAD
// ═══════════════════════════════════════════════════════════════

// 1. Helmet - Headers de seguridad (CSP, HSTS, X-Frame-Options, etc.)
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            scriptSrc: ["'self'", "'unsafe-inline'", "https://cdnjs.cloudflare.com"],
            styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
            fontSrc: ["'self'", "https://fonts.gstatic.com"],
            imgSrc: ["'self'", "data:", "https:"],
            connectSrc: ["'self'"],
        },
    },
    crossOriginEmbedderPolicy: false,
}));

// 2. CORS restrictivo
const corsOptions = {
    origin: function (origin, callback) {
        const allowedOrigins = [
            process.env.FRONTEND_URL || 'http://localhost:3333',
            'https://doyo-olimpo.onrender.com',
        ];
        
        // Permitir requests sin origin (mobile apps, Postman)
        if (!origin) return callback(null, true);
        
        if (allowedOrigins.includes(origin)) {
            callback(null, true);
        } else {
            console.log(`⚠️ CORS bloqueado desde: ${origin}`);
            callback(new Error('No permitido por CORS'));
        }
    },
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    credentials: true,
    optionsSuccessStatus: 204
};
app.use(cors(corsOptions));

// 3. Rate Limiting
const generalLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutos
    max: 100, // máximo 100 requests por ventana
    message: { 
        success: false, 
        error: 'Demasiadas peticiones, intentá de nuevo en 15 minutos' 
    },
    standardHeaders: true,
    legacyHeaders: false,
});

const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutos
    max: 10, // máximo 10 intentos de login
    message: { 
        success: false, 
        error: 'Demasiados intentos, esperá 15 minutos' 
    },
});

// 4. Body parser con límites
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: true, limit: '10kb' }));

// 5. Servir archivos estáticos (sin ejecutar scripts)
app.use(express.static(path.join(__dirname), {
    setHeaders: (res, path) => {
        if (path.endsWith('.html')) {
            res.setHeader('Cache-Control', 'no-cache');
        }
    }
}));

// Aplicar rate limiting general a todas las rutas API
app.use('/api/', generalLimiter);

// ═══════════════════════════════════════════════════════════════
// 📋 SCHEMAS DE VALIDACIÓN CON JOI
// ═══════════════════════════════════════════════════════════════

const reservaSchema = Joi.object({
    nombre: Joi.string().min(2).max(100).pattern(/^[a-zA-ZáéíóúÁÉÍÓÚñÑ\s]+$/).required()
        .messages({
            'string.pattern.base': 'El nombre solo puede contener letras y espacios',
            'string.min': 'El nombre debe tener al menos 2 caracteres',
            'string.max': 'El nombre no puede exceder 100 caracteres',
        }),
    telefono: Joi.string().pattern(/^\+?[0-9\s\-\(\)]{8,20}$/).required()
        .messages({
            'string.pattern.base': 'Formato de teléfono inválido',
        }),
    email: Joi.string().email().optional().allow('', null),
    clase: Joi.string().valid('box', 'funcional', 'fuerza', 'yoga', 'pilates', 'otro').required(),
    hora: Joi.string().pattern(/^([0-1]?[0-9]|2[0-3]):[0-5][0-9]$/).required()
        .messages({
            'string.pattern.base': 'Formato de hora inválido (HH:MM)',
        }),
    experiencia: Joi.string().valid('nunca', 'poco', 'regular', 'avanzado').optional(),
    mensaje: Joi.string().max(500).optional().allow('', null),
    plan: Joi.string().max(100).optional().allow('', null),
});

const horarioSchema = Joi.object({
    dia: Joi.string().valid('lunes', 'martes', 'miercoles', 'jueves', 'viernes', 'sabado', 'domingo').required(),
    hora: Joi.string().pattern(/^([0-1]?[0-9]|2[0-3]):[0-5][0-9]$/).required(),
    clase: Joi.string().required(),
    instructor: Joi.string().max(100).optional(),
    capacidad: Joi.number().integer().min(1).max(100).optional(),
});

// ═══════════════════════════════════════════════════════════════
// 🛠️ FUNCIONES UTILITARIAS
// ═══════════════════════════════════════════════════════════════

// Enmascarar datos sensibles para logs
function maskPhone(phone) {
    if (!phone) return '***';
    return phone.slice(0, -4) + '****';
}

function maskEmail(email) {
    if (!email) return '***';
    const [user, domain] = email.split('@');
    return user.slice(0, 2) + '***@' + domain;
}

// Logging seguro
function logReserva(reserva) {
    console.log('\n🔔 NUEVA RESERVA - Dojo Olimpo');
    console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
    console.log(`👤 Nombre: ${reserva.nombre}`);
    console.log(`📱 WhatsApp: ${maskPhone(reserva.telefono)}`);
    console.log(`📧 Email: ${maskEmail(reserva.email)}`);
    console.log(`💪 Clase: ${reserva.clase}`);
    console.log(`🕐 Horario: ${reserva.hora}`);
    console.log(`📝 Mensaje: ${reserva.mensaje || 'Sin comentarios'}`);
    console.log(`📦 Plan: ${reserva.plan || 'Clase gratis'}`);
    console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n');
}

// ═══════════════════════════════════════════════════════════════
// 📁 API RESERVAS
// ═══════════════════════════════════════════════════════════════

const RESERVAS_FILE = path.join(__dirname, 'reservas.json');

function leerReservas() {
    try {
        if (fs.existsSync(RESERVAS_FILE)) {
            const data = fs.readFileSync(RESERVAS_FILE, 'utf8');
            return JSON.parse(data);
        }
    } catch (e) {
        console.error('Error leyendo reservas:', e.message);
    }
    return [];
}

function guardarReservas(reservas) {
    try {
        fs.writeFileSync(RESERVAS_FILE, JSON.stringify(reservas, null, 2));
    } catch (e) {
        console.error('Error guardando reservas:', e.message);
    }
}

// GET /api/reservas - Obtener todas las reservas
app.get('/api/reservas', (req, res) => {
    const reservas = leerReservas();
    res.json({ success: true, data: reservas });
});

// POST /api/reservas - Crear nueva reserva
app.post('/api/reservas', (req, res) => {
    try {
        // Validar input
        const { error, value } = reservaSchema.validate(req.body, { abortEarly: false });
        
        if (error) {
            const errores = error.details.map(d => d.message);
            return res.status(400).json({ 
                success: false, 
                error: 'Datos inválidos',
                detalles: errores 
            });
        }

        const reservas = leerReservas();
        
        // Verificar que no haya duplicados recientes (mismo teléfono en últimos 5 min)
        const reciente = reservas.find(r => 
            r.telefono === value.telefono && 
            Date.now() - new Date(r.fecha).getTime() < 5 * 60 * 1000
        );
        
        if (reciente) {
            return res.status(429).json({ 
                success: false, 
                error: 'Ya tenés una reserva reciente, esperá unos minutos' 
            });
        }

        const nuevaReserva = {
            id: uuidv4(), // UUID en vez de Date.now()
            ...value,
            fecha: new Date().toISOString(),
            estado: 'pendiente',
            confirmada: false
        };

        reservas.push(nuevaReserva);
        guardarReservas(reservas);

        // Log seguro
        logReserva(nuevaReserva);

        // Generar link WhatsApp para el dueño
        const msgDueño = encodeURIComponent(
            `🏋️ NUEVA RESERVA - Dojo Olimpo\n\n` +
            `👤 ${nuevaReserva.nombre}\n` +
            `📱 ${nuevaReserva.telefono}\n` +
            `📧 ${nuevaReserva.email || '—'}\n` +
            `💪 ${nuevaReserva.clase}\n` +
            `🕐 ${nuevaReserva.hora}\n` +
            `📝 ${nuevaReserva.mensaje || 'Sin comentarios'}\n\n` +
            `Confirmar por WhatsApp`
        );
        const whatsappLink = `https://wa.me/${process.env.WHATSAPP_OWNER || '569XXXXXXXX'}?text=${msgDueño}`;
        console.log(`🔗 Link WhatsApp dueño: [GENERADO]`);

        res.json({
            success: true,
            data: nuevaReserva,
            whatsappLink: whatsappLink
        });
    } catch (error) {
        console.error('Error creando reserva:', error.message);
        res.status(500).json({ success: false, error: 'Error interno del servidor' });
    }
});

// PUT /api/reservas/:id - Actualizar estado de reserva
app.put('/api/reservas/:id', (req, res) => {
    try {
        const reservas = leerReservas();
        const id = req.params.id;
        const index = reservas.findIndex(r => r.id === id);

        if (index === -1) {
            return res.status(404).json({ success: false, error: 'Reserva no encontrada' });
        }

        // Actualizar solo campos permitidos
        const camposPermitidos = ['estado', 'confirmada', 'mensaje'];
        const actualizaciones = {};
        
        for (const campo of camposPermitidos) {
            if (req.body[campo] !== undefined) {
                actualizaciones[campo] = req.body[campo];
            }
        }

        reservas[index] = { ...reservas[index], ...actualizaciones };
        guardarReservas(reservas);

        res.json({ success: true, data: reservas[index] });
    } catch (error) {
        console.error('Error actualizando reserva:', error.message);
        res.status(500).json({ success: false, error: 'Error interno del servidor' });
    }
});

// DELETE /api/reservas/:id - Eliminar reserva
app.delete('/api/reservas/:id', (req, res) => {
    try {
        const reservas = leerReservas();
        const id = req.params.id;
        const index = reservas.findIndex(r => r.id === id);

        if (index === -1) {
            return res.status(404).json({ success: false, error: 'Reserva no encontrada' });
        }

        reservas.splice(index, 1);
        guardarReservas(reservas);

        res.json({ success: true });
    } catch (error) {
        console.error('Error eliminando reserva:', error.message);
        res.status(500).json({ success: false, error: 'Error interno del servidor' });
    }
});

// ═══════════════════════════════════════════════════════════════
// 📅 API HORARIOS
// ═══════════════════════════════════════════════════════════════

const HORARIOS_FILE = path.join(__dirname, 'horarios.json');

function leerHorarios() {
    try {
        if (fs.existsSync(HORARIOS_FILE)) {
            const data = fs.readFileSync(HORARIOS_FILE, 'utf8');
            return JSON.parse(data);
        }
    } catch (e) {
        console.error('Error leyendo horarios:', e.message);
    }
    return [];
}

function guardarHorarios(horarios) {
    try {
        fs.writeFileSync(HORARIOS_FILE, JSON.stringify(horarios, null, 2));
    } catch (e) {
        console.error('Error guardando horarios:', e.message);
    }
}

app.get('/api/horarios', (req, res) => {
    const horarios = leerHorarios();
    res.json({ success: true, data: horarios });
});

app.post('/api/horarios', (req, res) => {
    try {
        // Validar input
        const { error, value } = horarioSchema.validate(req.body, { abortEarly: false });
        
        if (error) {
            const errores = error.details.map(d => d.message);
            return res.status(400).json({ 
                success: false, 
                error: 'Datos inválidos',
                detalles: errores 
            });
        }

        const horarios = leerHorarios();
        const nuevo = { id: uuidv4(), ...value };
        horarios.push(nuevo);
        guardarHorarios(horarios);
        res.json({ success: true, data: nuevo });
    } catch (error) {
        res.status(500).json({ success: false, error: 'Error interno' });
    }
});

app.put('/api/horarios/:id', (req, res) => {
    try {
        const horarios = leerHorarios();
        const id = req.params.id;
        const index = horarios.findIndex(h => h.id === id);

        if (index === -1) {
            return res.status(404).json({ success: false, error: 'Horario no encontrado' });
        }

        horarios[index] = { ...horarios[index], ...req.body };
        guardarHorarios(horarios);
        res.json({ success: true, data: horarios[index] });
    } catch (error) {
        res.status(500).json({ success: false, error: 'Error interno' });
    }
});

app.delete('/api/horarios/:id', (req, res) => {
    try {
        let horarios = leerHorarios();
        const id = req.params.id;
        horarios = horarios.filter(h => h.id !== id);
        guardarHorarios(horarios);
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ success: false, error: 'Error interno' });
    }
});

// ═══════════════════════════════════════════════════════════════
// 🏠 RUTAS FRONTEND
// ═══════════════════════════════════════════════════════════════

app.get('*', (req, res, next) => {
    if (req.path.startsWith('/api/')) return next();
    res.sendFile(path.join(__dirname, 'index.html'));
});

// ═══════════════════════════════════════════════════════════════
// 🚀 INICIAR SERVIDOR
// ═══════════════════════════════════════════════════════════════

const server = app.listen(PORT, () => {
    console.log(`
╔════════════════════════════════════════════════════════════════╗
║  🏋️  DOYO OLIMPO - Servidor Backend                         ║
╠════════════════════════════════════════════════════════════════╣
║  🌐  http://localhost:${PORT}                                    ║
║  📡  API: http://localhost:${PORT}/api/reservas                ║
║  📋  Admin: http://localhost:${PORT}/admin/                    ║
╠════════════════════════════════════════════════════════════════╣
║  🔒 SEGURIDAD ACTIVADA                                        ║
║  ✅ Helmet (headers de seguridad)                             ║
║  ✅ CORS restrictivo                                          ║
║  ✅ Rate limiting (100 req/15min)                             ║
║  ✅ Validación de inputs (Joi)                                ║
║  ✅ UUIDs (no IDs predecibles)                                ║
║  ✅ Logs enmascarados                                         ║
╚════════════════════════════════════════════════════════════════╝
    `);
});

server.on('error', (err) => {
    console.error('❌ Error del servidor:', err.message);
});

// Handlers para errores no capturados
process.on('uncaughtException', (err) => {
    console.error('❌ Uncaught Exception:', err.message);
});

process.on('unhandledRejection', (reason, promise) => {
    console.error('❌ Unhandled Rejection:', reason);
});