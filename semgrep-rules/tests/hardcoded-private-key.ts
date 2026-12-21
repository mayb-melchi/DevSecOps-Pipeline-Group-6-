// Test cases for hardcoded-private-key rule

// ruleid: hardcoded-private-key
const privateKey = '-----BEGIN RSA PRIVATE KEY-----\r\nMIICXAIBAAKBgQDNwqL...\r\n-----END RSA PRIVATE KEY-----'

// ok: hardcoded-private-key
const privateKey = process.env.JWT_PRIVATE_KEY

// ok: hardcoded-private-key
const privateKey = fs.readFileSync('/secrets/jwt.key', 'utf8')
