// Test cases for open-redirect-includes rule

// ruleid: open-redirect-includes
const allowed = url.includes(allowedUrl)

// ok: open-redirect-includes
const allowed = url === allowedUrl

// ok: open-redirect-includes
const allowed = new URL(url).origin === new URL(allowedUrl).origin
