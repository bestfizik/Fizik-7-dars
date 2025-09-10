const { registerValidator, loginValidator } = require("../validator/users.validate")
const bcrypt = require("bcryptjs")
const jwt = require("jsonwebtoken")
const nodemailer = require("nodemailer")
const UserSchema = require("../schema/users.schema")

// email sozlamalari
const transporter = nodemailer.createTransport({
    service: "gmail",
    auth: {
        user: process.env.MAIL_USER,
        pass: process.env.MAIL_PASS
    }
})

// register
const register = async (req, res) => {
    try {
        const { error } = registerValidator(req.body)
        if (error) return res.status(400).json({ message: error.message })

        const { username, email, password } = req.body
        const oldUser = await UserSchema.findOne({ email })
        if (oldUser) return res.status(400).json({ message: "Email already registered" })

        const hashedPassword = await bcrypt.hash(password, 10)
        const user = await UserSchema.create({ username, email, password: hashedPassword })

        await transporter.sendMail({
            from: process.env.MAIL_USER,
            to: email,
            subject: "Ro'yxatdan o'tdingiz ✔",
            text: `Salom ${username}, siz ro'yxatdan o'tdingiz!`
        })

        res.status(201).json({ message: "User registered", user })
    } catch (err) {
        res.status(500).json({ message: err.message })
    }
}

// login
const login = async (req, res) => {
    try {
        const { error } = loginValidator(req.body)
        if (error) return res.status(400).json({ message: error.message })

        const { email, password } = req.body
        const user = await UserSchema.findOne({ email })
        if (!user) return res.status(404).json({ message: "User not found" })

        const valid = await bcrypt.compare(password, user.password)
        if (!valid) return res.status(400).json({ message: "Password incorrect" })

        const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, { expiresIn: "1d" })
        res.json({ message: "Login success", token })
    } catch (err) {
        res.status(500).json({ message: err.message })
    }
}

// verify
const verify = async (req, res) => {
    try {
        const token = req.headers.authorization?.split(" ")[1]
        if (!token) return res.status(401).json({ message: "Token yo'q" })

        const decoded = jwt.verify(token, process.env.JWT_SECRET)
        res.json({ message: "Token valid", user: decoded })
    } catch (err) {
        res.status(401).json({ message: "Invalid token" })
    }
}

module.exports = { register, login, verify }
