// Loads web-wallet/app.js in node with a fake page and a fake node, and
// drives a send through the form only. Stdin: {app, privkey, recipient,
// amount, rule, validKeys}. Stdout: the confirm texts, the RPC commands and
// the log.
import { readFileSync } from 'node:fs';
import * as nodeModule from 'node:module';
import { pathToFileURL } from 'node:url';

// Stdout carries only the result.
console.log = console.info = console.debug = console.error;

const input = JSON.parse(readFileSync(0, 'utf8'));
const appUrl = pathToFileURL(input.app).href;

const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const fromHex = (h) => {
    if (h.length % 2 || /[^0-9a-f]/i.test(h)) throw new Error('bad hex');
    return Uint8Array.from(h.match(/../g) || [], (x) => parseInt(x, 16));
};
// Node has no copy of @noble/curves here, so the test names the valid keys.
// The fake is the most lenient decoder: it ignores the three flag bits,
// takes the body mod p and checks no subgroup, so (0, 2) is a point.
const FIELD_PRIME = BigInt('0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf'
    + '6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab');
const bodyModP = (hex) => (BigInt('0x' + hex) & ((1n << 381n) - 1n)) % FIELD_PRIME;
function fakeG1Points(validKeys) {
    const point = () => ({ assertValidity() {}, equals(other) { return other === this; } });
    const ZERO = point();
    const validBodies = validKeys.map(bodyModP);
    return {
        ZERO,
        fromHex(hex) {
            if (hex === 'c0' + '00'.repeat(47)) return ZERO;
            const body = bodyModP(hex);
            if (body !== 0n && !validBodies.includes(body)) throw new Error('bad point');
            return point();
        },
    };
}
globalThis.__walletCrypto = {
    bytesToHex: toHex,
    hexToBytes: fromHex,
    // The send stops at the confirm dialog, so no real key math runs.
    bls12_381: {
        // The first byte gets the compression flag, as in a real key.
        getPublicKey: (priv) => Uint8Array.from(
            { length: 48 }, (_, i) => priv[i % priv.length] | (i === 0 ? 0x80 : 0)),
        sign: () => { throw new Error('no sign in this test'); },
        utils: { randomPrivateKey: () => new Uint8Array(32).fill(7) },
        G1: { ProjectivePoint: fakeG1Points(input.validKeys || []) },
    },
    sha256: () => { throw new Error('no hash in this test'); },
};
const STUBS = {
    '@noble/curves/bls12-381': 'export const bls12_381 = globalThis.__walletCrypto.bls12_381;',
    '@noble/hashes/sha256': 'export const sha256 = globalThis.__walletCrypto.sha256;',
    '@noble/hashes/utils':
        'export const bytesToHex = globalThis.__walletCrypto.bytesToHex;\n'
        + 'export const hexToBytes = globalThis.__walletCrypto.hexToBytes;',
};
// app.js has no package.json that marks it as a module, so the hooks also
// give its format.
const HOOKS = `
const STUBS = ${JSON.stringify(STUBS)};
const APP_URL = ${JSON.stringify(appUrl)};
export function resolve(specifier, context, nextResolve) {
    if (specifier in STUBS) {
        const url = 'data:text/javascript,' + encodeURIComponent(STUBS[specifier]);
        return { url, format: 'module', shortCircuit: true };
    }
    return nextResolve(specifier, context);
}
export function load(url, context, nextLoad) {
    if (url === APP_URL) return nextLoad(url, { ...context, format: 'module' });
    return nextLoad(url, context);
}
`;
const hooksUrl = 'data:text/javascript,' + encodeURIComponent(HOOKS);
// registerHooks starts in Node 22.15, and the CI runner can have an older Node.
if (typeof nodeModule.registerHooks === 'function') {
    nodeModule.registerHooks(await import(hooksUrl));
} else {
    nodeModule.register(hooksUrl);
}

const errors = [];

class FakeElement {
    constructor(id = null, tag = 'div') {
        this.id = id;
        this.tagName = tag.toUpperCase();
        this.value = '';
        this.textContent = '';
        this.innerHTML = '';
        this.innerText = '';
        this.type = 'text';
        this.disabled = false;
        this.checked = false;
        this.style = {};
        this.dataset = {};
        this.children = [];
        this.options = [];
        this.listeners = {};
        const classes = new Set();
        this.classList = {
            add: (...c) => c.forEach((x) => classes.add(x)),
            remove: (...c) => c.forEach((x) => classes.delete(x)),
            toggle: (c, on) => {
                const want = on === undefined ? !classes.has(c) : on;
                if (want) classes.add(c); else classes.delete(c);
                return want;
            },
            contains: (c) => classes.has(c),
            replace: (a, b) => { classes.delete(a); classes.add(b); },
            values: () => [...classes],
        };
    }
    addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
    removeEventListener(type, fn) {
        this.listeners[type] = (this.listeners[type] || []).filter((f) => f !== fn);
    }
    dispatchEvent(event) {
        for (const fn of this.listeners[event.type] || []) fn.call(this, event);
        return true;
    }
    fire(type) {
        const event = { type, target: this, preventDefault() {}, stopPropagation() {} };
        return (this.listeners[type] || []).map((fn) => fn.call(this, event));
    }
    appendChild(child) { this.children.push(child); return child; }
    append(...c) { c.forEach((x) => this.appendChild(x)); }
    prepend(...c) { this.children.unshift(...c); }
    insertBefore(child) { return this.appendChild(child); }
    removeChild(child) { this.children = this.children.filter((x) => x !== child); return child; }
    replaceChildren(...c) { this.children = c; }
    remove() {}
    setAttribute(k, v) { this[k] = v; }
    getAttribute(k) { return this[k] ?? null; }
    removeAttribute(k) { delete this[k]; }
    querySelector() { return new FakeElement(); }
    querySelectorAll() { return []; }
    closest() { return null; }
    focus() {}
    blur() {}
    click() { this.fire('click'); }
    scrollIntoView() {}
}

const elements = new Map();
const page = (id) => {
    if (!elements.has(id)) elements.set(id, new FakeElement(id));
    return elements.get(id);
};
globalThis.document = {
    getElementById: page,
    createElement: (tag) => new FakeElement(null, tag),
    createTextNode: (text) => ({ nodeType: 3, textContent: String(text) }),
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener() {},
    body: new FakeElement('body'),
};

const windowListeners = {};
Object.assign(globalThis, {
    window: globalThis,
    location: { protocol: 'http:', href: 'http://localhost/' },
    addEventListener: (t, fn) => (windowListeners[t] ||= []).push(fn),
    removeEventListener: () => {},
    dispatchEvent: () => true,
    confirm: () => false,
    alert: () => {},
});
const storage = new Map();
globalThis.localStorage = {
    getItem: (k) => (storage.has(k) ? storage.get(k) : null),
    setItem: (k, v) => storage.set(k, String(v)),
    removeItem: (k) => storage.delete(k),
};
Object.defineProperty(globalThis, 'navigator', {
    value: { clipboard: { writeText: async () => {} } },
    configurable: true,
});

globalThis.CodeMirror = {
    fromTextArea(textarea) {
        const handlers = {};
        return {
            getValue: () => textarea.value,
            setValue(v) {
                textarea.value = v;
                (handlers.change || []).forEach((fn) => fn());
            },
            on: (t, fn) => (handlers[t] ||= []).push(fn),
            refresh() {},
            focus() {},
            getWrapperElement: () => new FakeElement(),
            setOption() {},
        };
    },
};

// The confirm dialog shows its text and the user closes it: a cancel.
const confirmTexts = [];
globalThis.bootstrap = {
    Modal: class {
        constructor(el) { this.el = el; }
        show() {
            if (this.el.id !== 'confirmModal') return;
            confirmTexts.push(page('confirmModalBody').textContent);
            setImmediate(() => this.el.fire('hidden.bs.modal'));
        }
        hide() { this.el.fire('hidden.bs.modal'); }
        static getInstance() { return null; }
        static getOrCreateInstance(el) { return new this(el); }
    },
    Tab: class { constructor() {} show() {} },
};

// The node answers each request in order with the RPC envelope of server.py.
const NODE_DATA = {
    getbalance: { balance: '1000' },
    getsequence: { sequence_number: 0, tip_height: 5 },
    checktx: { admissible: null },
};
const sent = [];
globalThis.WebSocket = class {
    constructor(url) {
        this.url = url;
        setImmediate(() => this.onopen && this.onopen());
    }
    send(text) {
        sent.push(text);
        const reply = text === 'hello version=1'
            ? 'ok version=1'
            : JSON.stringify({ status: 'ok', command: text.split(' ')[0],
                               data: NODE_DATA[text.split(' ')[0]] || {} });
        setImmediate(() => {
            try {
                this.onmessage && this.onmessage({ data: reply });
            } catch (e) {
                errors.push(`${e.name}: ${e.message}`);
            }
        });
    }
    close() {}
};

const settle = async () => {
    for (let i = 0; i < 50; i++) await new Promise((r) => setImmediate(r));
};
process.on('unhandledRejection', (e) => errors.push(`${e.name}: ${e.message}`));

await import(appUrl);

page('import-sk').value = input.privkey;
page('btn-confirm-import').fire('click');
page('host').value = 'localhost';
page('port').value = '1';
page('btn-connect').fire('click');
await settle();

page('tx-recipient').value = input.recipient;
page('tx-amount').value = input.amount;
page('tx-rule').value = input.rule;
for (const result of page('btn-send').fire('click')) {
    try {
        await result;
    } catch (e) {
        errors.push(`${e.name}: ${e.message}`);
    }
}
await settle();

const logs = page('logs').children.map((div) => [
    div.classList.values().find((c) => c !== 'log-entry'),
    div.children.at(-1).textContent,
]);
process.stdout.write(JSON.stringify({ confirmTexts, sent, logs, errors }));
process.exit(0);
