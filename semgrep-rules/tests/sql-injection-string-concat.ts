// Test cases for sql-injection-string-concat rule

import * as models from '../models/index'

// ruleid: sql-injection-string-concat
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email}'`)

// ruleid: sql-injection-string-concat
models.sequelize.query(`SELECT * FROM Products WHERE name LIKE '%${criteria}%'`)

// ok: sql-injection-string-concat
models.sequelize.query('SELECT * FROM Users WHERE email = ?', { replacements: [req.body.email] })

// ok: sql-injection-string-concat
models.sequelize.query('SELECT * FROM Products WHERE name = :name', { replacements: { name: criteria } })
