require('dotenv').config()
const https = require('https')
const fs = require('fs')
const express = require('express')
const path = require('path')
const Database = require('better-sqlite3')
const bcrypt = require('bcrypt')
const nodemailer = require('nodemailer')
const jwt = require('jsonwebtoken')
const crypto = require('crypto')
const PDFDocument = require('pdfkit')
const logger = require('./logger')


if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
    throw new Error('JWT_SECRET must be set and at least 32 characters long')
}
if (!process.env.INTERNAL_API_KEY) {
    throw new Error('INTERNAL_API_KEY must be set')
}

const saltRounds = 12
const app = express()
app.use(express.json())
let db
let paypalToken = null
let paypalTokenExpiresAt = 0


let pending2FA = {}


const sslOptions = {
    key: fs.readFileSync(path.join(__dirname, '../key.pem')),
    cert: fs.readFileSync(path.join(__dirname, '../cert.pem'))
}


const transporer = nodemailer.createTransport({
    service: 'gmail',
    auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASSWORD
    }
})

// Requests are proxied through the SvelteKit server, so req.ip / user-agent are the
// SvelteKit server's. The real client IP/UA is forwarded in headers, which are only
// trusted when the request also carries the shared internal key.
function isInternalRequest(req) {
    const provided = req.headers['x-internal-key']
    const expected = process.env.INTERNAL_API_KEY
    return Boolean(expected && typeof provided === 'string' &&
        provided.length === expected.length &&
        crypto.timingSafeEqual(Buffer.from(provided), Buffer.from(expected)))
}

function clientInfo(req) {
    if (isInternalRequest(req) && req.headers['x-client-ip']) {
        return {
            ip: String(req.headers['x-client-ip']),
            userAgent: String(req.headers['x-client-ua'] || 'unknown')
        }
    }
    return {
        ip: req.ip || req.socket.remoteAddress,
        userAgent: req.headers['user-agent'] || 'unknown'
    }
}

function createFingerprint(req) {
    const { ip, userAgent } = clientInfo(req)
    return crypto.createHash('sha256').update(`${userAgent}|${ip}`).digest('hex')
}

function safeEqual(a, b) {
    const ba = Buffer.from(String(a))
    const bb = Buffer.from(String(b))
    return ba.length === bb.length && crypto.timingSafeEqual(ba, bb)
}


// Simple in-memory failure counter (fixed window). Fine for a single backend instance.
const RATE_WINDOW_MS = 15 * 60 * 1000
const LIMITS = {
    'login-user': 5,   // failed passwords per username
    'login-ip': 20,    // failed passwords per client IP
    '2fa-ip': 10       // failed 2FA codes per client IP
}
const MAX_2FA_ATTEMPTS = 5 // wrong codes before the pending 2FA is discarded
const failures = new Map()

function rateKey(kind, value) { return `${kind}:${value}` }

function isBlocked(kind, value) {
    const entry = failures.get(rateKey(kind, value))
    if (!entry) return false
    if (Date.now() > entry.resetAt) { failures.delete(rateKey(kind, value)); return false }
    return entry.count >= LIMITS[kind]
}

function recordFailure(kind, value) {
    const key = rateKey(kind, value)
    const now = Date.now()
    const entry = failures.get(key)
    if (!entry || now > entry.resetAt) failures.set(key, { count: 1, resetAt: now + RATE_WINDOW_MS })
    else entry.count++
}

function clearFailures(kind, value) { failures.delete(rateKey(kind, value)) }

setInterval(() => {
    const now = Date.now()
    for (const [key, entry] of failures) if (now > entry.resetAt) failures.delete(key)
    for (const [user, record] of Object.entries(pending2FA)) if (now > record.codeExpiresAt) delete pending2FA[user]
}, 60 * 1000).unref()

function logToSiem(type, user, req, severity, details) {
    try {
        const { ip } = clientInfo(req)
        const url = req.originalUrl || req.url
        const method = req.method
        const timestamp = new Date().toISOString()

        const stmt = db.prepare('INSERT INTO siem (type, user, ip, url, method, severity, details, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
        stmt.run(type, user, ip, url, method, severity, details, timestamp)
    } catch (error) {
        logger.error(`Failed to write to SIEM: ${error.message}`)
    }
}


async function send2FA(email, data) {
    const info = await transporer.sendMail({
        from: process.env.EMAIL_USER,
        to: email,
        subject: '2-Factor Authentication for SecureInsure',
        text: data
    })
}

async function sendPolicyEmail(email, pdfBuffer, policyNumber) {
    try {
        await transporer.sendMail({
            from: process.env.EMAIL_USER,
            to: email,
            subject: `Your SecureInsure Policy - ${policyNumber}`,
            text: 'Thank you for choosing SecureInsure. Please find your insurance policy attached to this email.',
            attachments: [
                {
                    filename: `Policy_${policyNumber}.pdf`,
                    content: pdfBuffer
                }
            ]
        })
        logger.info(`Policy email sent to ${email} for policy ${policyNumber}`)
    } catch (error) {
        logger.error(`Failed to send policy email to ${email}: ${error.message}`)
    }
}


function generate2FACode() {
    return crypto.randomInt(100000, 1000000).toString()
}


function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization']
    const token = authHeader && authHeader.split(' ')[1]

    if (!token) return res.status(401).json({ success: false, message: "No token" })

    jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
        if (err) {
            logToSiem('AUTH_FAILURE', 'unknown', req, 'medium', `Invalid token: ${err.message}`)
            return res.status(403).json({ success: false, message: "Invalid token" })
        }
        const currentFingerprint = createFingerprint(req)
        if (decoded.fingerprint != currentFingerprint) {
            logToSiem('SESSION_HIJACK_ATTEMPT', decoded.userObject.username, req, 'high', 'Fingerprint mismatch')
            return res.status(403).json({ success: false, message: "Validity check failed" })
        }
        req.user = decoded
        next()
    })

}


function requireAdmin(req, res, next) {
    if (req.user?.userObject?.role !== 'admin') {
        logToSiem('UNAUTHORIZED_ACCESS', req.user?.userObject?.username || 'unknown', req, 'high', 'Non-admin attempted admin endpoint')
        return res.status(403).json({ success: false, message: "Forbidden" })
    }
    next()
}


function requireInternalKey(req, res, next) {
    if (!isInternalRequest(req)) {
        return res.status(403).json({ success: false, message: "Forbidden" })
    }
    next()
}


function createUser(req, { name, lastname, username, password, email }, isAdmin) {
    return bcrypt.hash(password, saltRounds).then(hashedPassword => {
        const insert = db.transaction(() => {
            db.prepare('INSERT INTO user (username, password, name, lastname, email) VALUES (?, ?, ?, ?, ?)')
                .run(username, hashedPassword, name, lastname, email)
            db.prepare('INSERT INTO role (username, admin, regular) VALUES (?, ?, ?)')
                .run(username, isAdmin ? 1 : 0, 1)
        })
        insert()
    })
}


function createPolicyPDF(row) {

    return new Promise((resolve, reject) => {
        const doc = new PDFDocument({ margin: 50 })
        let buffers = []
        doc.on('data', buffers.push.bind(buffers))
        doc.on('end', () => resolve(Buffer.concat(buffers)))
        doc.on('error', reject)


        doc.fillColor('#3b82f6').fontSize(25).text('SecureInsure', { characterSpacing: 2 })
        doc.fillColor('#444').fontSize(10).text('Insurance Company', { characterSpacing: 1 })
        doc.moveDown(2)

        doc.rect(50, 120, 500, 40).fill('#f8fafc')
        doc.fillColor('#1e293b').fontSize(16).text(`Insurance policy: ${row.policy_number}`, 65, 133)
        doc.moveDown(4)
        doc.fillColor('#3b82f6').fontSize(12).text('Customer data ', 50)
        doc.underline(50, doc.y, 500, 1, { color: '#eee' })
        doc.moveDown(1)
        doc.fillColor('#444').fontSize(10)
        doc.text(`Name and Lastname: ${row.first_name} ${row.last_name}`)
        doc.text(`Username: ${row.username}`)
        doc.moveDown(2)

        doc.fillColor('#3bb82f6').fontSize(12).text('Coverage Details', 50)
        doc.moveDown(1)
        doc.fillColor('#444').fontSize(10)
        doc.text(`Product: ${row.policy_name}`)
        doc.text(`Type: ${row.type}`)
        doc.text(`Coverage amount: ${row.base_coverage.toLocaleString()} USD`)
        doc.moveDown(2)

        doc.rect(50, doc.y, 500, 50).fill('#eff6ff')
        doc.fillColor('#1e40af').text(`Valid from ${row.issue_date} to ${row.expiry_date}`)
        doc.end()
    })
}


async function getPayPalToken() {
    // Reuse the cached token until 60s before it expires, then fetch a new one
    if (paypalToken && Date.now() < paypalTokenExpiresAt - 60 * 1000) return paypalToken

    const auth = Buffer.from(`${process.env.PAYPAL_CLIENT}:${process.env.PAYPAL_SECRET}`).toString('base64')
    const response = await fetch(`${process.env.PAYPAL_URL}/v1/oauth2/token`, {
        method: "POST",
        body: "grant_type=client_credentials",
        headers: {
            Authorization: `Basic ${auth}`,
            "Content-Type": "application/x-www-form-urlencoded"
        }
    })

    if (!response.ok) {
        logger.error(`PayPal authentication failed with status ${response.status}`)
        throw new Error('PayPal authentication failed')
    }

    const data = await response.json()
    paypalToken = data.access_token
    paypalTokenExpiresAt = Date.now() + Number(data.expires_in || 0) * 1000
    logger.info(`PayPal access token obtained, valid for ${data.expires_in}s`)
    return paypalToken
}




app.get('/', (req, res) => {
    res.send('OK')
})


app.post('/api/register', async (req, res) => {
    try {
        const { name, lastname, username, password, email } = req.body

        if (!username || !password || !name || !lastname || !email) {
            logger.warn(`Registration attempt missing data`)
            return res.status(400).json({ success: false, message: "Data missing!" })
        }

        // Public registration always creates a regular user; admins are created via /api/admin/users
        await createUser(req, { name, lastname, username, password, email }, false)
        logger.info(`User registered successfully: ${username}`)
        logToSiem('USER_REGISTRATION', username, req, 'info', 'New user registered')
        return res.json({ success: true, message: "User added sucessfully!" })
    } catch (error) {
        if (error.code === 'SQLITE_CONSTRAINT_PRIMARYKEY') {
            return res.status(409).json({ success: false, message: "Username already taken" })
        }
        logger.error(`Registration error: ${error.message}`)
        return res.status(500).json({ success: false, message: "Internal server error" })
    }
})


app.post('/api/admin/users', authenticateToken, requireAdmin, async (req, res) => {
    try {
        const { name, lastname, username, password, email, admin } = req.body

        if (!username || !password || !name || !lastname || !email) {
            return res.status(400).json({ success: false, message: "Data missing!" })
        }

        await createUser(req, { name, lastname, username, password, email }, !!admin)
        logger.info(`User ${username} created by admin ${req.user.userObject.username} (admin=${!!admin})`)
        logToSiem('USER_CREATED_BY_ADMIN', req.user.userObject.username, req, 'warning', `Created user ${username} (admin=${!!admin})`)
        return res.json({ success: true, message: "User added sucessfully!" })
    } catch (error) {
        if (error.code === 'SQLITE_CONSTRAINT_PRIMARYKEY') {
            return res.status(409).json({ success: false, message: "Username already taken" })
        }
        logger.error(`Admin user creation error: ${error.message}`)
        return res.status(500).json({ success: false, message: "Internal server error" })
    }
})


// Used when the username doesn't exist so the response time doesn't reveal that
const DUMMY_HASH = bcrypt.hashSync(crypto.randomBytes(16).toString('hex'), saltRounds)

app.post('/api/login', async (req, res) => {
    try {
        const { username, password } = req.body

        if (typeof username !== 'string' || typeof password !== 'string' || !username || !password) {
            return res.status(400).json({ success: false, message: "Data missing!" })
        }

        const { ip } = clientInfo(req)
        if (isBlocked('login-user', username) || isBlocked('login-ip', ip)) {
            logger.warn(`Login blocked by rate limit for user ${username} from ${ip}`)
            logToSiem('BRUTE_FORCE_BLOCKED', username, req, 'high', 'Too many failed login attempts')
            return res.status(429).json({ success: false, message: "Too many failed attempts. Try again in 15 minutes." })
        }

        const user = db.prepare("SELECT * FROM user WHERE username = ?").get(username)
        const passwordsMatch = await bcrypt.compare(password, user ? user.password : DUMMY_HASH)

        if (!user || !passwordsMatch) {
            recordFailure('login-user', username)
            recordFailure('login-ip', ip)
            logger.warn(`Login failed for user ${username}`)
            logToSiem('LOGIN_FAILURE', username, req, 'medium', user ? 'Invalid password' : 'Unknown username')
            return res.status(401).json({ success: false, message: "Invalid username or password" })
        }

        clearFailures('login-user', username)

        // Upgrade hashes created with the old, weaker cost factor
        if (bcrypt.getRounds(user.password) < saltRounds) {
            const upgraded = await bcrypt.hash(password, saltRounds)
            db.prepare('UPDATE user SET password = ? WHERE username = ?').run(upgraded, username)
            logger.info(`Password hash upgraded for user ${username}`)
        }

        const code2FA = generate2FACode()
        await send2FA(user.email, `Your 2-factor auth code is: ${code2FA}`)

        pending2FA[username] = {
            code2FA,
            codeExpiresAt: Date.now() + 5 * 60 * 1000,
            attempts: 0,
            fingerprint: createFingerprint(req) // 2FA must be completed from the same client
        }
        logger.info(`Login successful, 2FA initiated for user: ${username}`)
        return res.json({ success: true, message: "Proceed to 2FA verification" })
    } catch (error) {
        logger.error(`Login error: ${error.message}`)
        return res.status(500).json({ success: false, message: "Internal server error" })
    }
})

app.post('/api/check-2fa', (req, res) => {
    const { username, code } = req.body

    if (!username || !code) {
        return res.status(400).json({ success: false, message: "Missing data" })
    }

    const { ip } = clientInfo(req)
    if (isBlocked('2fa-ip', ip)) {
        logToSiem('BRUTE_FORCE_BLOCKED', username, req, 'high', 'Too many failed 2FA attempts from IP')
        return res.status(429).json({ success: false, message: "Too many failed attempts. Try again in 15 minutes." })
    }

    const record = pending2FA[username]

    if (!record) {
        recordFailure('2fa-ip', ip)
        logger.warn(`2FA check failed: No pending code for ${username}`)
        logToSiem('2FA_FAILURE', username, req, 'low', 'No pending code found')
        return res.status(400).json({ success: false, message: "Code not found" })
    }

    if (Date.now() > record.codeExpiresAt) {
        delete pending2FA[username]
        logger.warn(`2FA check failed: Code expired for ${username}`)
        logToSiem('2FA_FAILURE', username, req, 'low', 'Code expired')
        return res.status(401).json({ success: false, message: "Code has expired" })
    }

    if (record.fingerprint !== createFingerprint(req)) {
        recordFailure('2fa-ip', ip)
        logToSiem('2FA_FAILURE', username, req, 'high', '2FA attempted from a different client than the login')
        return res.status(401).json({ success: false, message: "Invalid code" })
    }

    if (!safeEqual(record.code2FA, code)) {
        record.attempts++
        recordFailure('2fa-ip', ip)
        if (record.attempts >= MAX_2FA_ATTEMPTS) {
            delete pending2FA[username]
            logger.warn(`2FA locked for ${username} after ${record.attempts} invalid codes`)
            logToSiem('BRUTE_FORCE_BLOCKED', username, req, 'high', `2FA discarded after ${record.attempts} invalid codes`)
            return res.status(401).json({ success: false, message: "Too many invalid codes. Please log in again." })
        }
        logger.warn(`2FA check failed: Invalid code for ${username}`)
        logToSiem('2FA_FAILURE', username, req, 'medium', `Invalid code (attempt ${record.attempts})`)
        return res.status(401).json({ success: false, message: "Invalid code" })
    }

    const getUser = db.prepare("SELECT u.username, u.name, u.lastname, r.admin, r.regular FROM user u INNER JOIN role r on u.username = r.username WHERE u.username = ?")
    const user = getUser.get(username)

    const role = user.admin === 1 ? 'admin' : 'regular'
    const userObject = {
        username: user.username,
        name: user.name,
        lastname: user.lastname,
        role: role
    }
    delete pending2FA[username]
    const fingerprint = createFingerprint(req)


    const token = jwt.sign({ userObject, fingerprint }, process.env.JWT_SECRET, { expiresIn: '1h' })
    logger.info(`2FA successful, token generated for user: ${username}`)
    logToSiem('LOGIN_SUCCESS', username, req, 'info', '2FA successful, token generated')
    return res.json({ success: true, message: "code good", token: token })
})


app.get('/test', authenticateToken, (req, res) => {
    res.send('OK')
})


app.post('/api/add-policy', authenticateToken, requireAdmin, async (req, res) => {
    const { name, description, basePrice, baseCoverage, type, validFor } = req.body

    if (!name || !description || !basePrice || !baseCoverage || !type || !validFor) {
        return res.status(400).json({ success: false, message: "Data missing" })
    }


    try {

        const addPolicy = db.prepare('INSERT INTO policy (name, description, base_price, base_coverage, type, valid_for) VALUES (?,?, ?, ?, ?, ?)')
        const addedPolicy = addPolicy.run(name, description, basePrice, baseCoverage, type, validFor)
        if (addedPolicy.changes === 1) {
            logger.info(`Policy added: ${name} by user ${req.user.userObject.username}`)
            logToSiem('POLICY_CREATION', req.user.userObject.username, req, 'info', `Policy ${name} created`)
            return res.json({ success: true, message: "Policy added sucessfully" })
        }

    } catch (error) {
        logger.error(`Error adding policy: ${error.message}`)
        return res.status(500).json({ success: false, message: "Internal server error" })

    }
})


app.get('/api/policies', authenticateToken, async (req, res) => {

    try {
        const getPolicies = db.prepare('SELECT * FROM policy')
        const policies = getPolicies.all()
        logger.info(`All policies fetched by ${req.user.userObject.username}`)

        return res.json({ sucess: true, message: "Policies fetched", policies })

    } catch (error) {
        logger.error(error)
        return res.status(500).json({ success: false, message: "Internal server error" })
    }
})


app.get('/api/user/policies', authenticateToken, async (req, res) => {
    try {
        const getPolicies = db.prepare('SELECT * FROM purchased_policy pu INNER JOIN policy p on pu.policy_id = p.id WHERE username = ?')
        const user = req.user
        const policies = getPolicies.all(user.userObject.username)
        logger.info(`User policies fetched for ${user.userObject.username}`)

        return res.json({ sucess: true, message: "User policies fetched", policies })

    } catch (error) {
        logger.error(error)
        return res.status(500).json({ success: false, message: "Internal server error" })
    }
})



app.post('/api/create-order', authenticateToken, async (req, res) => {

    const { policyId, amount } = req.body
    const username = req.user.userObject.username

    try {

        const policy = db.prepare("SELECT name, base_price, valid_for from policy WHERE id = ?").get(policyId)
        if (!policy) {
            return res.status(404).json({ success: false, message: "Policy not found" })
        }

        if (Number(amount) !== policy.base_price) {
            logger.warn(`Price tampering detected for policy ${policyId} by ${username}. Expected: ${policy.base_price}, Received: ${amount}`)
            logToSiem('DATA_TAMPERING', username, req, 'critical', `Price mismatch: Expected ${policy.base_price}, got ${amount}`)
            return res.status(400).json({ success: false, message: "Price has been tampered with" })
        }



        const response = await fetch(`${process.env.PAYPAL_URL}/v2/checkout/orders`, {
            method: 'POST',
            headers: {
                "Content-Type": "application/json",
                Authorization: `Bearer ${await getPayPalToken()}`
            },
            body: JSON.stringify({
                intent: 'CAPTURE',
                purchase_units: [{
                    // Always charge the price from the database, never the client-supplied value
                    amount: { currency_code: 'USD', value: policy.base_price.toFixed(2) },
                    description: policy.name

                }],
                application_context: {
                    shipping_preference: 'NO_SHIPPING',
                    user_action: 'PAY_NOW'
                }
            })
        })

        const order = await response.json()
        if (!response.ok || !order.id) {
            logger.error(`PayPal order creation failed for policy ${policyId}: ${response.status} ${JSON.stringify(order)}`)
            return res.status(502).json({ success: false, message: "Payment provider error" })
        }

        const policyNumber = `SG-${crypto.randomBytes(5).toString('hex').toUpperCase()}`
        const currentDate = new Date(Date.now())
        let expiry_date = new Date(currentDate.getTime())
        expiry_date.setDate(expiry_date.getDate() + Number(policy.valid_for))

        const addPolicy = db.prepare('INSERT INTO purchased_policy (purchase_id, policy_number, username, policy_id, status, issue_date, expiry_date) VALUES (?,?, ?, ?, ?, ?, ?)')

        addPolicy.run(order.id, policyNumber, username, policyId, 'UNPAID', currentDate.toLocaleDateString(), expiry_date.toLocaleDateString())
        logger.info(`Order created for policy ${policyId} by user ${username}. Order ID: ${order.id}`)

        return res.status(response.status).json({ success: true, order })

    } catch (error) {
        logger.error(`Error creating order: ${error.message}`)
        res.status(500).json({ success: false, message: "Internal server error" })

    }
})


app.post('/api/capture-order', authenticateToken, async (req, res) => {
    try {
        // Only the user who created the order may capture it
        const pending = db.prepare('SELECT username FROM purchased_policy WHERE purchase_id = ?').get(req.body.orderId)
        if (!pending || pending.username !== req.user.userObject.username) {
            logToSiem('UNAUTHORIZED_ACCESS', req.user.userObject.username, req, 'high', `Attempt to capture foreign/unknown order ${req.body.orderId}`)
            return res.status(404).json({ success: false, message: "Order not found" })
        }

        const response = await fetch(`${process.env.PAYPAL_URL}/v2/checkout/orders/${req.body.orderId}/capture`, {
            method: 'POST',
            headers: {
                "Content-Type": "application/json",
                Authorization: `Bearer ${await getPayPalToken()}`
            }
        })


        const captureData = await response.json()

        if (!response.ok) {
            logger.error(`Capture failed for order ${req.body.orderId}: ${JSON.stringify(captureData)}`)
            return res.status(response.status).json({ success: false, captureData })
        }



        if (captureData.status === 'COMPLETED') {
            const updatePurchasedPolicy = db.prepare(`UPDATE purchased_policy SET status = ? WHERE purchase_id = ?`)
            updatePurchasedPolicy.run('ACTIVE', captureData.id)

            logger.info(`Order captured successfully: ${captureData.id}. Policy status updated to ACTIVE.`)

            const getPolicy = db.prepare('SELECT policy_number from purchased_policy WHERE purchase_id = ?')
            const policy = getPolicy.get(captureData.id)

            const fullDetailsQuery = db.prepare('SELECT pp.*, p.name as policy_name, p.base_coverage, p.type, u.name as first_name, u.lastname as last_name, u.email FROM purchased_policy pp JOIN policy p on pp.policy_id = p.id JOIN user u on pp.username = u.username WHERE pp.purchase_id = ?')
            const details = fullDetailsQuery.get(captureData.id)

            if (details) {
                const pdfBuffer = await createPolicyPDF(details)
                await sendPolicyEmail(details.email, pdfBuffer, details.policy_number)
            }

            res.json({ success: true, message: 'Payment sucessfull', policy })
        } else {
            logger.warn(`Order capture status not COMPLETED: ${captureData.status}`)
            res.json({ success: false, message: "Payment failed" })
        }



    } catch (error) {
        logger.error(`Error capturing order: ${error.message}`)
        res.status(500).json({ success: false, message: "Internal server error" })
    }
})


app.get('/api/users', authenticateToken, requireAdmin, async (req, res) => {
    try {

        const getUsers = db.prepare("SELECT u.username, u.name, u.lastname, r.admin, r.regular FROM user u INNER JOIN role r on u.username = r.username")

        const users = getUsers.all()
        logger.info(`User list fetched. Count: ${users.length}`)

        return res.json({ success: true, message: "Users fetched", users })

    } catch (error) {
        logger.error(`Error fetching users: ${error.message}`)
        res.status(500).json({ success: false, message: "Internal server error" })
    }
})



app.get('/api/policy/download/:policyNumber', authenticateToken, async (req, res) => {
    const { policyNumber } = req.params
    try {
        const query = db.prepare('SELECT pp.*, p.name as policy_name, p.base_coverage, p.type, u.name as first_name, u.lastname as last_name FROM purchased_policy pp JOIN policy p on pp.policy_id = p.id JOIN user u on pp.username = u.username WHERE pp.policy_number = ?')

        const policy = query.get(policyNumber)

        const requester = req.user.userObject
        if (!policy || (policy.username !== requester.username && requester.role !== 'admin')) {
            if (policy) logToSiem('UNAUTHORIZED_ACCESS', requester.username, req, 'high', `Attempt to download foreign policy ${policyNumber}`)
            return res.status(404).json({ success: false, message: "Policy not found" })
        }

        const pdfBuffer = await createPolicyPDF(policy)
        logger.info(`Policy PDF downloaded: ${policyNumber} by ${req.user.userObject.username}`)
        res.setHeader('Content-Type', 'application/pdf')
        res.setHeader('Content-Disposition', `attachment; filename=Policy_${policyNumber}.pdf`)
        res.send(pdfBuffer)

    } catch (error) {
        logger.error(`Error downloading policy PDF: ${error.message}`)
        res.status(500).json({ success: false, message: "Internal server error" })
    }
})


app.post('/api/siem/log', requireInternalKey, async (req, res) => {

    const { type, user, ip, url, method, severity, details, timestamp } = req.body
    if (!type || !user || !ip || !url || !method || !severity || !details || !timestamp) {
        return res.status(400).json({ success: false, message: "Data misssing" })
    }
    try {
        const addSiem = db.prepare('INSERT INTO siem (type, user, ip, url, method, severity, details, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
        const siem = addSiem.run(type, user, ip, url, method, severity, details, timestamp)
        if (siem.changes == 1) {
            logger.info(`SIEM log entry added: ${type} - ${user}`)
            return res.json({ success: true, message: 'Log added' })
        }
        return res.status(500).json({ success: false, message: "Log adding failed" })
    } catch (error) {
        logger.error(`Error adding SIEM log: ${error.message}`)
        res.status(500).json({ success: false, message: "Internal server error" })
    }
})

app.get('/api/siem/logs', authenticateToken, requireAdmin, async (req, res) => {

    try {
        const getLogs = db.prepare('SELECT * FROM siem')
        const logs = getLogs.all()
        logger.info(`SIEM logs fetched. Count: ${logs.length}`)

        return res.json({ success: true, message: "Logs fetched", logs })

    } catch (error) {
        logger.error(`Error fetching SIEM logs: ${error.message}`)
        res.status(500).json({ success: false, message: "Internal server error" })
    }
})

const PORT = 8443

// Open the database before accepting requests; without it the server is useless, so exit.
try {
    db = new Database(path.join(__dirname, 'SecureInsure.db'), { fileMustExist: true })
    logger.info("database connected")
} catch (error) {
    logger.error(`Failed to open database: ${error.message}`)
    process.exit(1)
}

https.createServer(sslOptions, app).listen(PORT, async () => {
    logger.info(`Server running on port ${PORT}`)
    try {
        await getPayPalToken()
    } catch (error) {
        // Not fatal: getPayPalToken() retries on the next payment request
        logger.error(`Initial PayPal authentication failed: ${error.message}`)
    }
})
