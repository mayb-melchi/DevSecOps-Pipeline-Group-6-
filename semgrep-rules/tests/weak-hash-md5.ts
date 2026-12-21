// Test cases for weak-hash-md5 rule
import crypto from 'node:crypto'

// ruleid: weak-hash-md5
export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')

// ok: weak-hash-md5
export const hash = (data: string) => crypto.createHash('sha256').update(data).digest('hex')
