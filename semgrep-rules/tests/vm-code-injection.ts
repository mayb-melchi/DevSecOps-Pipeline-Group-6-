// Test cases for vm-code-injection rule
import vm from 'node:vm'

// ruleid: vm-code-injection
vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })

// ok: vm-code-injection
const result = JSON.parse(orderLinesData)
