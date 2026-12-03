const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')

// An MCP rule's Edit opens an inline form inside a details element. Cancel
// closes that details without submitting, and clicks elsewhere are ignored.
const source = fs.readFileSync(path.join(__dirname, '../assets/js/settings.js'), 'utf8')
const start = source.indexOf('// An MCP rule\'s Edit opens an inline form')
assert(start > 0, 'Missing the MCP rule edit cancel hook')
const hook = source.slice(start)

const listeners = {}
const context = {
  document: { addEventListener(name, callback) { (listeners[name] = listeners[name] || []).push(callback) } },
  goferT: (key) => key,
}
vm.runInNewContext(hook, context)
assert.equal(listeners.click?.length, 1, 'The hook listens for clicks')

function details(open) {
  return { open, closest(selector) { assert.equal(selector, '[data-mcp-rule-edit]'); return this } }
}
function buttonIn(container) {
  return {
    closest(selector) {
      if (selector === '[data-mcp-rule-edit-cancel]') return this
      if (selector === '[data-mcp-rule-edit]') return container
      return null
    },
  }
}

const open = details(true)
const cancel = buttonIn(open)
let prevented = 0
listeners.click[0]({ target: cancel, preventDefault() { prevented++ } })
assert.equal(open.open, false, 'Cancel closes the inline edit form')
assert.equal(prevented, 1, 'Cancel does not submit a form')

const other = { closest() { return null } }
listeners.click[0]({ target: other, preventDefault() { prevented++ } })
assert.equal(prevented, 1, 'Clicks outside the cancel button are ignored')

console.log('MCP rule edit: cancel closes the inline form, other clicks are ignored.')
