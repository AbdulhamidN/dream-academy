const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');
require('dotenv').config();

const app = express();

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname))); // Serve frontend

// ============ DATABASE MODELS ============

const User = mongoose.model('User', new mongoose.Schema({
    name: { type: String, required: true },
    email: { type: String, required: true, unique: true },
    password: { type: String, required: true, select: false },
    phone: String,
    role: { type: String, enum: ['student', 'admin'], default: 'student' }
}, { timestamps: true }));

const Course = mongoose.model('Course', new mongoose.Schema({
    title: { type: String, required: true },
    category: { type: String, enum: ['technology', 'free-training'], required: true },
    description: String,
    icon: String,
    gradient: String,
    priceUSD: { type: Number, default: 0 },
    priceETB: { type: Number, default: 0 },
    duration: String,
    level: String,
    features: [String],
    isActive: { type: Boolean, default: true }
}, { timestamps: true }));

const Enrollment = mongoose.model('Enrollment', new mongoose.Schema({
    user: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    course: { type: mongoose.Schema.Types.ObjectId, ref: 'Course' },
    status: { type: String, enum: ['pending', 'paid', 'completed'], default: 'pending' },
    paymentMethod: String,
    amountPaid: Number,
    currency: String
}, { timestamps: true }));

const Contact = mongoose.model('Contact', new mongoose.Schema({
    name: String,
    email: String,
    phone: String,
    subject: String,
    message: String
}, { timestamps: true }));

const Newsletter = mongoose.model('Newsletter', new mongoose.Schema({
    email: { type: String, unique: true },
    subscribedAt: { type: Date, default: Date.now }
}));

// ============ MIDDLEWARE ============

const protect = async (req, res, next) => {
    let token = req.headers.authorization?.split(' ')[1];
    if (!token) return res.status(401).json({ success: false, message: 'Not authorized' });
    
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET || 'secret');
        req.user = await User.findById(decoded.id);
        next();
    } catch (error) {
        res.status(401).json({ success: false, message: 'Token invalid' });
    }
};

const admin = (req, res, next) => {
    if (req.user?.role === 'admin') next();
    else res.status(403).json({ success: false, message: 'Admin access required' });
};

// ============ AUTH ROUTES ============

app.post('/api/auth/register', async (req, res) => {
    try {
        const { name, email, password, phone } = req.body;
        const exists = await User.findOne({ email });
        if (exists) return res.status(400).json({ success: false, message: 'User exists' });
        
        const hashedPassword = await bcrypt.hash(password, 10);
        const user = await User.create({ name, email, password: hashedPassword, phone });
        
        const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET || 'secret', { expiresIn: '30d' });
        
        res.status(201).json({
            success: true,
            token,
            user: { id: user._id, name: user.name, email: user.email, role: user.role }
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        const user = await User.findOne({ email }).select('+password');
        
        if (!user || !(await bcrypt.compare(password, user.password))) {
            return res.status(401).json({ success: false, message: 'Invalid credentials' });
        }
        
        const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET || 'secret', { expiresIn: '30d' });
        
        res.json({
            success: true,
            token,
            user: { id: user._id, name: user.name, email: user.email, role: user.role }
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/auth/me', protect, (req, res) => {
    res.json({ success: true, data: req.user });
});

// ============ COURSE ROUTES ============

app.get('/api/courses', async (req, res) => {
    try {
        const { category, search } = req.query;
        const query = { isActive: true };
        if (category) query.category = category;
        if (search) {
            query.$or = [
                { title: { $regex: search, $options: 'i' } },
                { description: { $regex: search, $options: 'i' } }
            ];
        }
        const courses = await Course.find(query);
        res.json({ success: true, count: courses.length, data: courses });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/courses/:id', async (req, res) => {
    try {
        const course = await Course.findById(req.params.id);
        if (!course) return res.status(404).json({ success: false, message: 'Not found' });
        res.json({ success: true, data: course });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/courses', protect, admin, async (req, res) => {
    try {
        const course = await Course.create(req.body);
        res.status(201).json({ success: true, data: course });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// ============ ENROLLMENT ROUTES ============

app.post('/api/enrollments', protect, async (req, res) => {
    try {
        const { courseId, paymentMethod, currency } = req.body;
        
        const existing = await Enrollment.findOne({ user: req.user.id, course: courseId });
        if (existing) return res.status(400).json({ success: false, message: 'Already enrolled' });
        
        const course = await Course.findById(courseId);
        if (!course) return res.status(404).json({ success: false, message: 'Course not found' });
        
        const isFree = course.priceUSD === 0 || course.category === 'free-training';
        const amount = isFree ? 0 : (currency === 'ETB' ? course.priceETB : course.priceUSD);
        
        const enrollment = await Enrollment.create({
            user: req.user.id,
            course: courseId,
            status: isFree ? 'paid' : 'pending',
            paymentMethod: isFree ? 'free' : paymentMethod,
            amountPaid: amount,
            currency: currency || 'USD'
        });
        
        res.status(201).json({
            success: true,
            data: enrollment,
            message: isFree ? 'Enrolled successfully!' : 'Enrollment created. Complete payment.'
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/enrollments/my', protect, async (req, res) => {
    try {
        const enrollments = await Enrollment.find({ user: req.user.id })
            .populate('course', 'title icon duration priceUSD priceETB category');
        res.json({ success: true, count: enrollments.length, data: enrollments });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// ============ CONTACT ROUTES ============

app.post('/api/contact', async (req, res) => {
    try {
        await Contact.create(req.body);
        res.status(201).json({ success: true, message: 'Message sent!' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// ============ NEWSLETTER ROUTES ============

app.post('/api/newsletter/subscribe', async (req, res) => {
    try {
        await Newsletter.create({ email: req.body.email });
        res.status(201).json({ success: true, message: 'Subscribed!' });
    } catch (error) {
        if (error.code === 11000) {
            return res.status(400).json({ success: false, message: 'Already subscribed' });
        }
        res.status(500).json({ success: false, message: error.message });
    }
});

// ============ SEED DATA ============

app.get('/api/seed', async (req, res) => {
    try {
        await Course.deleteMany();
        
        const courses = [
            {
                title: 'Quantum Computing',
                category: 'technology',
                description: 'Learn fundamentals of quantum mechanics and quantum programming.',
                icon: 'fas fa-atom',
                gradient: 'linear-gradient(135deg, #6366f1, #06b6d4)',
                priceUSD: 299,
                priceETB: 16500,
                duration: '12 Weeks',
                level: 'Advanced',
                features: ['12 Weeks Duration', 'Live Projects', 'Certificate Included']
            },
            {
                title: 'Artificial Intelligence',
                category: 'technology',
                description: 'Master machine learning, deep learning, and neural networks.',
                icon: 'fas fa-brain',
                gradient: 'linear-gradient(135deg, #8b5cf6, #ec4899)',
                priceUSD: 249,
                priceETB: 13700,
                duration: '10 Weeks',
                level: 'Intermediate',
                features: ['10 Weeks Duration', 'Python & TensorFlow', 'Real-world Projects']
            },
            {
                title: 'Cybersecurity',
                category: 'technology',
                description: 'Learn ethical hacking, network security, and cryptography.',
                icon: 'fas fa-shield-alt',
                gradient: 'linear-gradient(135deg, #10b981, #059669)',
                priceUSD: 199,
                priceETB: 10950,
                duration: '8 Weeks',
                level: 'Intermediate',
                features: ['8 Weeks Duration', 'CEH Preparation', 'Hands-on Labs']
            },
            {
                title: 'Full Stack Development',
                category: 'technology',
                description: 'Complete web development course covering frontend and backend.',
                icon: 'fas fa-code',
                gradient: 'linear-gradient(135deg, #f59e0b, #d97706)',
                priceUSD: 199,
                priceETB: 10950,
                duration: '12 Weeks',
                level: 'Beginner',
                features: ['12 Weeks Duration', 'MERN Stack', 'Portfolio Projects']
            },
            {
                title: 'UI/UX Design',
                category: 'technology',
                description: 'Create stunning user interfaces and experiences.',
                icon: 'fas fa-paint-brush',
                gradient: 'linear-gradient(135deg, #06b6d4, #0891b2)',
                priceUSD: 149,
                priceETB: 8200,
                duration: '8 Weeks',
                level: 'Beginner',
                features: ['8 Weeks Duration', 'Figma & Adobe XD', 'Design Systems']
            },
            {
                title: 'Video Editing',
                category: 'technology',
                description: 'Master professional video editing with Adobe tools.',
                icon: 'fas fa-video',
                gradient: 'linear-gradient(135deg, #ef4444, #dc2626)',
                priceUSD: 129,
                priceETB: 7100,
                duration: '6 Weeks',
                level: 'Beginner',
                features: ['6 Weeks Duration', 'Premiere Pro & AE', 'Color Grading']
            },
            {
                title: 'Content Creation',
                category: 'technology',
                description: 'Create engaging content for blogs and social media.',
                icon: 'fas fa-pen-nib',
                gradient: 'linear-gradient(135deg, #8b5cf6, #7c3aed)',
                priceUSD: 99,
                priceETB: 5450,
                duration: '6 Weeks',
                level: 'Beginner',
                features: ['6 Weeks Duration', 'SEO Writing', 'Content Strategy']
            },
            {
                title: 'Social Media Management',
                category: 'technology',
                description: 'Master social media marketing and analytics.',
                icon: 'fas fa-hashtag',
                gradient: 'linear-gradient(135deg, #ec4899, #db2777)',
                priceUSD: 99,
                priceETB: 5450,
                duration: '6 Weeks',
                level: 'Beginner',
                features: ['6 Weeks Duration', 'All Platforms', 'Analytics Tools']
            },
            {
                title: 'Leadership Excellence Program',
                category: 'free-training',
                description: 'Develop essential leadership and team management skills.',
                icon: 'fas fa-crown',
                gradient: 'linear-gradient(135deg, #6366f1, #06b6d4)',
                priceUSD: 0,
                priceETB: 0,
                duration: '4 Weeks',
                level: 'All Levels',
                features: ['4 Weeks Duration', 'Online', 'Certificate Included']
            },
            {
                title: 'Startup Launchpad',
                category: 'free-training',
                description: 'Learn to validate ideas and launch your startup.',
                icon: 'fas fa-rocket',
                gradient: 'linear-gradient(135deg, #f59e0b, #d97706)',
                priceUSD: 0,
                priceETB: 0,
                duration: '6 Weeks',
                level: 'All Levels',
                features: ['6 Weeks Duration', 'Hybrid', 'Mentorship Included']
            },
            {
                title: 'Digital Marketing Mastery',
                category: 'free-training',
                description: 'Master SEO, PPC, email marketing, and analytics.',
                icon: 'fas fa-bullhorn',
                gradient: 'linear-gradient(135deg, #10b981, #059669)',
                priceUSD: 0,
                priceETB: 0,
                duration: '5 Weeks',
                level: 'All Levels',
                features: ['5 Weeks Duration', 'Online', 'Real Campaigns']
            },
            {
                title: 'Personal Branding Workshop',
                category: 'free-training',
                description: 'Build a powerful personal brand online.',
                icon: 'fas fa-user-tie',
                gradient: 'linear-gradient(135deg, #8b5cf6, #7c3aed)',
                priceUSD: 0,
                priceETB: 0,
                duration: '3 Weeks',
                level: 'All Levels',
                features: ['3 Weeks Duration', 'Online', 'LinkedIn Optimization']
            },
            {
                title: 'Financial Literacy Bootcamp',
                category: 'free-training',
                description: 'Understand personal finance and investment strategies.',
                icon: 'fas fa-chart-line',
                gradient: 'linear-gradient(135deg, #06b6d4, #0891b2)',
                priceUSD: 0,
                priceETB: 0,
                duration: '4 Weeks',
                level: 'All Levels',
                features: ['4 Weeks Duration', 'Online', 'Investment Basics']
            },
            {
                title: 'Executive Communication Skills',
                category: 'free-training',
                description: 'Master public speaking and negotiation tactics.',
                icon: 'fas fa-comments',
                gradient: 'linear-gradient(135deg, #ef4444, #dc2626)',
                priceUSD: 0,
                priceETB: 0,
                duration: '4 Weeks',
                level: 'All Levels',
                features: ['4 Weeks Duration', 'Hybrid', 'Public Speaking']
            }
        ];
        
        await Course.insertMany(courses);
        
        // Create admin user
        const adminExists = await User.findOne({ email: 'admin@dreamx.com' });
        if (!adminExists) {
            const hashedPassword = await bcrypt.hash('admin123', 10);
            await User.create({
                name: 'Admin',
                email: 'admin@dreamx.com',
                password: hashedPassword,
                role: 'admin'
            });
        }
        
        res.json({ success: true, message: '✅ Database seeded! Admin: admin@dreamx.com / admin123' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// ============ SERVE FRONTEND ============

app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

// ============ START SERVER ============

const PORT = process.env.PORT || 5000;

mongoose.connect(process.env.MONGO_URI || 'mongodb://localhost:27017/dreamx-academy')
    .then(() => {
        console.log('✅ MongoDB Connected');
        app.listen(PORT, () => {
            console.log(`\n🚀 DreamX Academy Server running!`);
            console.log(`📍 Backend API: http://localhost:${PORT}/api`);
            console.log(`🌐 Frontend: http://localhost:${PORT}`);
            console.log(`\n📝 First time setup:`);
            console.log(`   1. Visit: http://localhost:${PORT}/api/seed`);
            console.log(`   2. Then visit: http://localhost:${PORT}`);
            console.log(`\n👤 Admin login: admin@dreamx.com / admin123\n`);
        });
    })
    .catch(err => {
        console.error('❌ MongoDB connection error:', err);
        console.log('\n💡 Make sure MongoDB is installed and running!');
        console.log('   Download: https://www.mongodb.com/try/download/community\n');
        process.exit(1);
    });