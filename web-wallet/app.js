// Using global variables from CDN scripts
import { bls12_381 as bls } from '@noble/curves/bls12-381';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';

// --- State ---
let socket = null;
let currentKeyPair = null;
let isConnected = false;
// Requests sent and replies read on this connection. The node answers in order.
let rpcRequestsSent = 0;
let rpcRepliesSeen = 0;
let savedWallets = {}; // name -> {priv: hex, pub: hex}
let pendingSequence = null;
// Last tip height the node reported, from getsequence. null until asked, and a
// transaction cannot be built without it: every transaction must name the
// height at which it expires.
let tipHeight = null;
// Blocks a transaction stays includable for. Mirrors tau_defs.DEFAULT_TX_EXPIRY_BLOCKS.
const DEFAULT_EXPIRY_BLOCKS = 1000; // Track local sequence to prevent 'expected 1 got 0' on rapid sends
let _pendingPolicyTx = null; // { seq } while a policy-change tx awaits the node's answer
let _policyWalk = null; // { address, rows, pages, retries, command, waiting } while the request view reads its pages
// 10 000 rows at 50 rows a page: a bound for one refresh of the request view.
const POLICY_REQUEST_MAX_PAGES = 200;
// The node lets one connection send 5 commands a second.
// The rest is for the other panels.
const POLICY_REQUEST_PAGE_DELAY_MS = 250;
// A RATE_LIMITED answer names the command `rate_limit`, not the page.
// The walk sends the refused page again after this wait,
// at most this many times.
const POLICY_REQUEST_RETRY_DELAY_MS = 1000;
const POLICY_REQUEST_MAX_RETRIES = 5;
let _pendingGovTx = null; // { seq, activeTab } — set during gov tx send, consumed on SUCCESS/FAILURE
let _pendingPreview = null; // { nonce, sentFingerprint } — tracks in-flight preview request

let _proposalsState = {
    status: 'not_loaded',  // 'not_loaded' | 'loading' | 'loaded' | 'error'
    proposals: [],         // Array of normalized ProposalViewModel
    lastRefreshedAt: null, // Date or null
    stale: false,          // true if a subsequent fetch failed after a successful one
    requestNonce: 0,       // stale-response protection
    errorMessage: null,    // string if status==='error'
};
let _selectedProposal = {
    updateId: null,        // full 64-char hex or null
    sourcedFromList: false, // true if selected from proposals list (not manual paste)
};
let _govRefreshThrottleUntil = 0; // timestamp, minimum 5s between requests
// Governance state (must run before init() → initGovernance() → addRevisionEditor / restoreGovDraft)
const GOV_LIMITS = {
    MAX_REVISIONS: 10,
    MAX_REVISION_BYTES: 102400,
    MAX_TOTAL_PAYLOAD_BYTES: 512000,
};
let previewNonce = 0;
let latestPreview = { fingerprint: null, updateId: null, status: 'idle' };
let governanceAdvisory = null;
const GOV_DEBUG = false;
let revisionEditors = [];

// A transfer amount, the rule input i2 and the custom fee o8 are bv[24]; an
// account balance can be larger. Max value is 2**24 - 1 = 16777215.
// Compute with exponentiation, NOT `1 << 24`: JS bitwise
// shifts operate on 32-bit ints with a mod-32 shift count, so `1 << N` silently
// wraps for N >= 32 (e.g. `1 << 64 === 1`).
const TAU_BV_WIDTH = 24;
const MAX_TAU_TRANSFER_AMOUNT = 2 ** TAU_BV_WIDTH - 1;

// --- DOM Elements ---
const hostInput = document.getElementById('host');
const portInput = document.getElementById('port');
const btnConnect = document.getElementById('btn-connect');
const statusDiv = document.getElementById('connection-status');
const connectionInfo = document.getElementById('connection-info');

const panels = {
    wallet: document.getElementById('wallet-panel'),
    addressBook: document.getElementById('address-book-panel'),
    info: document.getElementById('info-panel'),
    tx: document.getElementById('tx-panel'),
    policy: document.getElementById('policy-panel')
};

// Address Book DOM
const contactNameInput = document.getElementById('contact-name');
const contactPubkeyInput = document.getElementById('contact-pubkey');
const btnSaveContact = document.getElementById('btn-save-contact');
const contactsListDiv = document.getElementById('contacts-list');
let addressBook = {}; // name -> pubkey hex

const btnGenerate = document.getElementById('btn-generate');
const btnImport = document.getElementById('btn-import');
const importArea = document.getElementById('import-area');
const importSkInput = document.getElementById('import-sk');
const btnConfirmImport = document.getElementById('btn-confirm-import');
const walletDisplay = document.getElementById('wallet-display');
const pubKeyInput = document.getElementById('pubkey');
const privKeyInput = document.getElementById('privkey');
const btnRevealSk = document.getElementById('btn-reveal-sk');

const statBalance = document.getElementById('stat-balance');
const statSequence = document.getElementById('stat-sequence');
const btnRefresh = document.getElementById('btn-refresh');
const btnGetState = document.getElementById('btn-get-state');

const btnSend = document.getElementById('btn-send');
const txRecipient = document.getElementById('tx-recipient');
const btnRefreshAccounts = document.getElementById('btn-refresh-accounts');
const knownAccountsList = document.getElementById('known-accounts-menu'); // UPDATED for Dropdown

const txAmount = document.getElementById('tx-amount');
const txFeeLimit = document.getElementById('tx-fee-limit');
const txRule = document.getElementById('tx-rule');
const txCustom = document.getElementById('tx-custom'); // New element
const ruleValidationStatus = document.getElementById('rule-validation-status');
const customValidationStatus = document.getElementById('custom-validation-status');
const btnRandomRule = document.getElementById('btn-random-rule');

// Wallet Management DOM
const walletSelect = document.getElementById('wallet-select');
const btnDeleteWallet = document.getElementById('btn-delete-wallet');
const saveWalletArea = document.getElementById('save-wallet-area');
const walletNameInput = document.getElementById('wallet-name');
const btnSaveWallet = document.getElementById('btn-save-wallet');
const btnShowSave = document.getElementById('btn-show-save');

const logsDiv = document.getElementById('logs');
const btnClearLogs = document.getElementById('btn-clear-logs');
const btnCopyLogs = document.getElementById('btn-copy-logs');

const tabBtns = document.querySelectorAll('.tab-btn');
const tabContents = document.querySelectorAll('.tab-content');

// Governance DOM (must exist before init() → initGovernance())
const govActivateHeight = document.getElementById('gov-activate-height');
const govHeightAdvisory = document.getElementById('gov-height-advisory');
const govRevisionsContainer = document.getElementById('gov-revisions-container');
const btnAddRevision = document.getElementById('btn-add-revision');
const govPatchEnable = document.getElementById('gov-patch-enable');
const govPatchFields = document.getElementById('gov-patch-fields');
const govPatchAdvanced = document.getElementById('gov-patch-advanced');
const govPatchRaw = document.getElementById('gov-patch-raw');
const govPreviewId = document.getElementById('gov-preview-id');
const btnCopyPreviewId = document.getElementById('btn-copy-preview-id');
const btnUsePreviewId = document.getElementById('btn-use-preview-id');
const govPreviewStatus = document.getElementById('gov-preview-status');
const govVoteUpdateId = document.getElementById('gov-vote-update-id');
const btnPasteDraftId = document.getElementById('btn-paste-draft-id');
const govVoteIdStatus = document.getElementById('gov-vote-id-status');
const btnGovSend = document.getElementById('btn-gov-send');
const policyFee = document.getElementById('pc-fee');

const btnRefreshProposals = document.getElementById('btn-refresh-proposals');
const govProposalsTimestamp = document.getElementById('gov-proposals-timestamp');
const govValidatorBanner = document.getElementById('gov-validator-banner');
const pNotLoaded = document.getElementById('gov-proposals-not-loaded');
const pLoading = document.getElementById('gov-proposals-loading');
const pEmpty = document.getElementById('gov-proposals-empty');
const pError = document.getElementById('gov-proposals-error');
const pErrorMsg = document.getElementById('gov-proposals-error-msg');
const pList = document.getElementById('gov-proposals-list');
const pStale = document.getElementById('gov-proposals-stale');
const govSelectionSummary = document.getElementById('gov-selection-summary');
const govSelectedDisplayId = document.getElementById('gov-selected-display-id');
const btnClearSelection = document.getElementById('btn-clear-selection');
const govSelectionAdvisory = document.getElementById('gov-selection-advisory');

// --- CodeMirror Editors ---
let ruleEditor = null;
let customEditor = null;

// --- Custom Confirm Modal ---
let confirmModalInstance = null;
let confirmPromiseResolve = null;

function customConfirm(message) {
    if (!confirmModalInstance) {
        const el = document.getElementById('confirmModal');
        if (el) {
            confirmModalInstance = new bootstrap.Modal(el);
            document.getElementById('btn-confirm-action').addEventListener('click', () => {
                if (confirmPromiseResolve) confirmPromiseResolve(true);
                confirmPromiseResolve = null;
                confirmModalInstance.hide();
            });
            el.addEventListener('hidden.bs.modal', () => {
                if (confirmPromiseResolve) {
                    confirmPromiseResolve(false);
                    confirmPromiseResolve = null;
                }
            });
        } else {
            // Fallback
            return Promise.resolve(window.confirm(message));
        }
    }

    return new Promise(resolve => {
        document.getElementById('confirmModalBody').textContent = message;
        confirmPromiseResolve = resolve;
        confirmModalInstance.show();
    });
}

// --- Initialization ---
function init() {
    log("Web Wallet initialized.");

    // Initialize CodeMirror Editors
    if (txRule) {
        ruleEditor = CodeMirror.fromTextArea(txRule, {
            mode: "simple",
            theme: "material-ocean",
            lineNumbers: true,
            lineWrapping: true,
            indentUnit: 4,
            viewportMargin: Infinity
        });
        // Make sure it sizes correctly when unhidden
        document.querySelectorAll('button[data-bs-toggle="tab"]').forEach(tabBtn => {
            tabBtn.addEventListener('shown.bs.tab', function (e) {
                if (ruleEditor) ruleEditor.refresh();
                if (customEditor) customEditor.refresh();
            });
        });
    }

    if (txCustom) {
        customEditor = CodeMirror.fromTextArea(txCustom, {
            mode: "simple",
            theme: "material-ocean",
            lineNumbers: true,
            lineWrapping: true,
            indentUnit: 4,
            viewportMargin: Infinity
        });
    }

    // Event Listeners
    btnConnect.addEventListener('click', toggleConnection);
    btnGenerate.addEventListener('click', generateKey);
    btnImport.addEventListener('click', () => {
        importArea.style.display = 'block';
        saveWalletArea.style.display = 'none';
        // walletDisplay.style.display = 'none'; // Keep display visible if we have one
    });
    btnConfirmImport.addEventListener('click', importKey);
    btnRevealSk.addEventListener('click', async (e) => {
        e.preventDefault();
        if (privKeyInput.type === 'password') {
            const confirmed = await customConfirm("Warning: Anyone with access to your screen can see your private key. Are you sure you want to reveal it?");
            if (confirmed) {
                privKeyInput.type = 'text';
                btnRevealSk.textContent = 'Hide';
            }
        } else {
            privKeyInput.type = 'password';
            btnRevealSk.textContent = 'Reveal';
        }
    });

    // Copy buttons
    document.querySelectorAll('.copy-btn').forEach(btn => {
        btn.addEventListener('click', (e) => {
            const targetId = e.target.dataset.target;
            const el = document.getElementById(targetId);
            if (el && el.value) {
                navigator.clipboard.writeText(el.value);
                log(`Copied ${targetId} to clipboard.`);
            }
        });
    });

    btnRefresh.addEventListener('click', refreshInfo);
    if (btnGetState) btnGetState.addEventListener('click', () => sendRpc('gettaustate'));
    btnSend.addEventListener('click', onSendTransaction);
    btnClearLogs.addEventListener('click', () => logsDiv.innerHTML = '');
    if (btnCopyLogs) {
        btnCopyLogs.addEventListener('click', () => {
            if (logsDiv.innerText.trim()) {
                navigator.clipboard.writeText(logsDiv.innerText);
                log("Copied logs to clipboard.", "success");
            }
        });
    }
    if (btnRefreshAccounts) btnRefreshAccounts.addEventListener('click', refreshKnownAccounts);

    if (txAmount) {
        txAmount.min = "1";
        txAmount.max = String(MAX_TAU_TRANSFER_AMOUNT);
        txAmount.step = "1";
    }

    // Rule Logic
    ruleEditor.on('change', onRuleEdited);
    [txRecipient, txAmount, txFeeLimit].forEach((field) => {
        if (field) field.addEventListener('input', onDraftFieldEdited);
    });
    if (customEditor) customEditor.on('change', onDraftFieldEdited);
    btnRandomRule.addEventListener('click', () => {
        const rule = generateRandomTauRule();
        ruleEditor.setValue(rule);
        onRuleEdited();
    });

    // Wallet and Address Book Management Listeners
    loadSavedWallets();
    loadAddressBook();
    walletSelect.addEventListener('change', onWalletSelect);
    btnShowSave.addEventListener('click', () => saveWalletArea.style.display = 'block');
    btnSaveWallet.addEventListener('click', saveCurrentWallet);
    btnDeleteWallet.addEventListener('click', deleteSelectedWallet);
    btnSaveContact.addEventListener('click', saveContact);

    // Tabs
    // Tabs - Handled by Bootstrap data-bs-toggle attributes

    initGovernance();
}

// --- WebSocket Logic ---
let connectionAttempts = [];
let connectionIndex = 0;

function toggleConnection() {
    if (isConnected) {
        if (socket) socket.close();
        return;
    }

    const host = hostInput.value;
    const port = portInput.value;

    // Determine the URLs to attempt
    if (window.location.protocol === 'https:') {
        // If served over HTTPS, WS will be blocked by mixed content policy, so only try WSS
        connectionAttempts = [`wss://${host}:${port}`];
    } else {
        // If local/HTTP, try WSS first, then fallback to WS
        connectionAttempts = [`wss://${host}:${port}`, `ws://${host}:${port}`];
    }

    connectionIndex = 0;
    btnConnect.disabled = true;
    statusDiv.textContent = "Connecting...";

    attemptConnection();
}

function attemptConnection() {
    if (connectionIndex >= connectionAttempts.length) {
        log(`All connection attempts failed.`, "error");
        btnConnect.disabled = false;
        statusDiv.textContent = "Disconnected";
        return;
    }

    const url = connectionAttempts[connectionIndex];
    log(`Connecting to ${url}...`);

    try {
        socket = new WebSocket(url);

        socket.onopen = () => {
            log(`WebSocket Open on ${url}. Sending Handshake...`);
            // Handshake
            socket.send("hello version=1");
        };

        socket.onmessage = (event) => {
            const msg = event.data;
            log(`RECV: ${msg}`, 'recv');

            // Handle Handshake Response
            if (!isConnected && msg.startsWith("ok version=1")) {
                isConnected = true;
                onRpcConnectionOpened();
                statusDiv.textContent = "Connected";
                statusDiv.classList.replace("disconnected", "connected");
                btnConnect.textContent = "Disconnect";
                btnConnect.disabled = false;
                enablePanels(true);

                connectionInfo.textContent = `Connected to node at ${url} (${msg})`;

                // Auto refresh if key exists
                if (currentKeyPair) {
                    refreshInfo();
                }
                // Refresh accounts on connect
                refreshKnownAccounts();
                recheckRuleIfNotChecked();
            } else if (!isConnected && msg.startsWith("error")) {
                log("Handshake Error. Closing.");
                socket.close();
            } else if (isConnected) {
                // Determine what command this might be for based on context?
                // For simplified wallet, logs are enough for now.
                // We could parse getbalance responses etc.
                onRpcReply(msg);
            }
        };

        socket.onclose = () => {
            _policyWalk = null;
            if (!isConnected) {
                log(`Connection to ${url} closed/failed.`);
                connectionIndex++;
                attemptConnection();
            } else {
                log("Disconnected.");
                isConnected = false;
                statusDiv.textContent = "Disconnected";
                statusDiv.classList.replace("connected", "disconnected");
                btnConnect.textContent = "Connect";
                btnConnect.disabled = false;
                enablePanels(false);
                connectionInfo.textContent = "";
                socket = null;
                onRuleCheckConnectionClosed();
            }
        };

        socket.onerror = (err) => {
            if (!isConnected) {
                log(`WebSocket Error on ${url}`, "warn");
            } else {
                log("WebSocket Error", "error");
                console.error(err);
            }
        };

    } catch (e) {
        log(`Connection failed for ${url}: ${e.message}`, "error");
        if (!isConnected) {
            connectionIndex++;
            attemptConnection();
        } else {
            btnConnect.disabled = false;
        }
    }
}

function enablePanels(enabled) {
    Object.values(panels).forEach(p => {
        if (enabled) p.classList.remove('disabled');
        else p.classList.add('disabled');
    });
    checkGovPanelState();
}

// The handshake reply is not counted, so the first request has index 0.
function onRpcConnectionOpened() {
    rpcRequestsSent = 0;
    rpcRepliesSeen = 0;
}

function onRpcReply(msg) {
    handleServerResponse(msg, rpcRepliesSeen++);
}

// The index of the request on this connection, or null when no request went.
async function sendRpc(command) {
    if (!socket || !isConnected) {
        log("Not connected.", "error");
        return null;
    }
    log(`SEND: ${command}`, 'sent');
    socket.send(command);
    return rpcRequestsSent++;
}

function handleServerResponse(msg, replyIndex) {
    // All blockchain command responses use the standard JSON envelope:
    //   {"status":"ok","command":"<name>","data":{...}}
    //   {"status":"error","command":"<name>","error":{"code","message","details"?}}
    let env = null;
    try {
        env = JSON.parse(msg);
    } catch (e) {
        // Non-envelope line (e.g. a plain log echo). Nothing to route.
        env = null;
    }
    if (replyIndex !== undefined) onRuleCheckReply(replyIndex, env);
    if (!env || typeof env !== 'object' || typeof env.command !== 'string') {
        return;
    }

    const ok = env.status === 'ok';
    const data = (env.data && typeof env.data === 'object') ? env.data : {};
    const errMsg = (env.error && env.error.message) ? env.error.message : 'Request failed.';

    if (_policyWalk && replyIndex === _policyWalk.waiting) {
        onPolicyRequestsAnswer(env.command, ok, data, errMsg);
        return;
    }

    switch (env.command) {
        case 'getbalance':
            if (ok) statBalance.textContent = data.balance;
            else log(`getbalance: ${errMsg}`, 'error');
            break;

        case 'getsequence':
            if (ok) {
                const seq = parseInt(data.sequence_number);
                statSequence.textContent = seq;
                // The tip rides along with the sequence, because a transaction
                // needs both: the sequence to order it and the height its
                // expire_at_height is counted from.
                if (Number.isInteger(data.tip_height)) tipHeight = data.tip_height;
                // Only update pending if it's null (initial load) or the
                // confirmed sequence has caught up/surpassed our local tracking.
                if (pendingSequence === null || seq > pendingSequence) {
                    pendingSequence = seq;
                }
                checkGovPanelState();
                recheckRuleIfNotChecked();
                onDraftFieldEdited();
            } else {
                log(`getsequence: ${errMsg}`, 'error');
            }
            break;

        case 'gettaustate':
            if (ok) {
                const state = (data.rules_state || '').trim();
                log(`Tau State:\n${state}`, 'success');
                if (ruleEditor && state) ruleEditor.setValue(state);
            } else {
                log(`gettaustate: ${errMsg}`, 'error');
            }
            break;

        case 'getallaccounts':
            if (ok) updateKnownAccounts(data.accounts || []);
            else log(`getallaccounts: ${errMsg}`, 'error');
            break;

        case 'getupdateid':
            window.dispatchEvent(new CustomEvent('govPreviewResponse', {
                detail: ok
                    ? { status: 'ok', update_id: data.update_id, input_echo: data.input_echo }
                    : { status: 'error', error: errMsg }
            }));
            break;

        case 'getgovernance':
            window.dispatchEvent(new CustomEvent('govStatusResponse', {
                detail: ok ? data : { error: errMsg }
            }));
            break;

        case 'getruleoffer':
            window.dispatchEvent(new CustomEvent('ruleOfferResponse', {
                detail: ok ? { status: 'ok', rule_text: data.rule_text || '' } : { status: 'error', error: errMsg }
            }));
            break;

        case 'getapprovalpreview':
            window.dispatchEvent(new CustomEvent('approvalPreviewResponse', {
                detail: ok ? { status: 'ok', data: data } : { status: 'error', error: errMsg }
            }));
            break;

        case 'getapprovalrequests':
            // The answer of a walk that a new walk, a key switch or a close
            // ended.
            if (!ok) log(`getapprovalrequests: ${errMsg}`, 'error');
            break;

        case 'checktx':
            // The label of the rule shows the answer (onRuleCheckReply).
            if (!ok) log(`checktx: ${errMsg}`, 'warn');
            break;

        case 'sendtx':
            if (ok) {
                log(`SUCCESS: ${data.message || 'Transaction queued.'}${data.tx_hash ? ' tx=' + data.tx_hash : ''}`, 'success');
                if (_pendingPolicyTx) {
                    const policySeq = _pendingPolicyTx.seq;
                    _pendingPolicyTx = null;
                    if (pendingSequence === null || policySeq >= pendingSequence) {
                        pendingSequence = policySeq + 1;
                        statSequence.textContent = `(Pending) ${policySeq + 1}`;
                        onDraftFieldEdited();
                    }
                    log("Policy transaction accepted by node.", "success");
                }
                if (_pendingGovTx) {
                    const govSeq = _pendingGovTx.seq;
                    const govTab = _pendingGovTx.activeTab;
                    _pendingGovTx = null;
                    if (pendingSequence === null || govSeq >= pendingSequence) {
                        pendingSequence = govSeq + 1;
                        statSequence.textContent = `(Pending) ${govSeq + 1}`;
                        onDraftFieldEdited();
                    }
                    log("Governance transaction accepted by node.", "success");
                    clearGovInputs(govTab);
                }
            } else {
                log(`FAILURE: ${errMsg}`, 'error');
                const errCode = (env.error && env.error.code) || '';
                const errDetails = (env.error && env.error.details) || {};
                // Reactive fee auto-estimate: the chain returns the computed
                // required fee on rejection. Prefill the fee field so the user
                // can resend at the correct cap (no dry-run RPC exists).
                if (errCode === 'FEE_LIMIT_TOO_LOW' && txFeeLimit &&
                        Number.isFinite(Number(errDetails.required_fee))) {
                    txFeeLimit.value = String(errDetails.required_fee);
                    onDraftFieldEdited();
                    log(`Fee limit too low. Updated fee limit to required ${errDetails.required_fee}. Review and resend.`, 'warn');
                } else if (errCode === 'INSUFFICIENT_FUNDS' &&
                        errDetails.required !== undefined) {
                    log(`Insufficient funds: balance ${errDetails.balance}, need at least ${errDetails.required}.`, 'warn');
                }
                if (errCode === 'FEE_LIMIT_TOO_LOW' && _pendingPolicyTx && policyFee &&
                        Number.isFinite(Number(errDetails.required_fee))) {
                    policyFee.value = String(errDetails.required_fee);
                }
                if (_pendingPolicyTx) {
                    _pendingPolicyTx = null;
                } else if (_pendingGovTx) {
                    // Governance tx failed — leave sequence unchanged, clear pending state
                    _pendingGovTx = null;
                } else {
                    // user_tx failed — reset optimistic sequence
                    pendingSequence = null;
                    onDraftFieldEdited();
                }
            }
            break;

        default:
            if (!ok) log(`${env.command}: ${errMsg}`, 'error');
            break;
    }
}

function refreshKnownAccounts() {
    sendRpc("getallaccounts");
}

let lastKnownServerAccounts = [];

function updateKnownAccounts(accounts = null) {
    if (accounts !== null) lastKnownServerAccounts = accounts;

    const listEl = document.getElementById('known-accounts-menu');
    if (!listEl) {
        log("Error: could not find known accounts menu element.", "error");
        return;
    }

    listEl.innerHTML = '<li><h6 class="dropdown-header">Contacts & Known Accounts</h6></li>'; // Clear

    // 1. Add Contacts from Address Book 
    const contactKeys = Object.keys(addressBook).sort();
    if (contactKeys.length > 0) {
        contactKeys.forEach(name => {
            const pubkey = addressBook[name];
            const li = document.createElement('li');
            const a = document.createElement('a');
            a.className = 'dropdown-item';
            a.style.fontFamily = 'monospace';
            a.href = '#';
            a.textContent = `👤 ${name} (${pubkey.substring(0, 12)}...)`;
            a.title = pubkey;
            a.addEventListener('click', (e) => {
                e.preventDefault();
                txRecipient.value = pubkey;
                onDraftFieldEdited();
            });
            li.appendChild(a);
            listEl.appendChild(li);
        });

        listEl.appendChild(document.createElement('li')).innerHTML = '<hr class="dropdown-divider">';
    }

    if (!Array.isArray(lastKnownServerAccounts) || lastKnownServerAccounts.length === 0) return;

    lastKnownServerAccounts.forEach(acc => {
        // Skip adding it again if it's already in the users address book (exact match)
        if (Object.values(addressBook).includes(acc)) return;

        const li = document.createElement('li');
        const a = document.createElement('a');
        a.className = 'dropdown-item';
        a.style.fontFamily = 'monospace';
        a.href = '#';
        a.textContent = `🌐 ${acc}`;
        a.addEventListener('click', (e) => {
            e.preventDefault();
            txRecipient.value = acc;
            onDraftFieldEdited();
        });
        li.appendChild(a);
        listEl.appendChild(a);
    });
    log(`Refreshed ${lastKnownServerAccounts.length} known accounts.`);
}

// Expose for debugging
window.saveCurrentWallet = saveCurrentWallet;
window.loadSavedWallets = loadSavedWallets;
window.currentKeyPair = currentKeyPair; // Expose keypair too


// --- Crypto & Wallet Logic ---

function generateKey() {
    try {
        const privKey = bls.utils.randomPrivateKey();
        const pubKey = bls.getPublicKey(privKey);

        setWallet(privKey, pubKey);
        log("New Keypair Generated.");
    } catch (e) {
        log(`Error generating key: ${e.message}`, "error");
    }
}

function importKey() {
    const hex = importSkInput.value.trim();
    if (!hex) return;
    try {
        const privKey = hexToBytes(hex);
        if (privKey.length !== 32) throw new Error("Private key must be 32 bytes");

        const pubKey = bls.getPublicKey(privKey);
        setWallet(privKey, pubKey);

        importSkInput.value = "";
        importArea.style.display = "none";
        log("Key Imported.");
    } catch (e) {
        log(`Import failed: ${e.message}`, "error");
    }
}

function setWallet(privKey, pubKey) {
    // Ensure keys are Uint8Array
    const privBytes = privKey instanceof Uint8Array ? privKey : new Uint8Array(privKey);
    const pubBytes = pubKey instanceof Uint8Array ? pubKey : new Uint8Array(pubKey);

    currentKeyPair = {
        priv: privBytes,
        pub: pubBytes
    };

    privKeyInput.value = bytesToHex(privBytes);
    pubKeyInput.value = bytesToHex(pubBytes);

    walletDisplay.style.display = 'block';

    // Reset pending sequence when switching wallets
    pendingSequence = null;
    _policyWalk = null;

    checkGovPanelState();
    if (isConnected) refreshInfo();
    recheckRuleIfNotChecked();
    onDraftFieldEdited();
}

function refreshInfo() {
    if (!currentKeyPair) return;
    const pubHex = bytesToHex(currentKeyPair.pub);

    // Get Balance
    sendRpc(`getbalance ${pubHex}`);

    // Get Sequence
    sendRpc(`getsequence ${pubHex}`);
}




// The amount text of the transfer to send, or null for no transfer. Amount 0
// with a rule input sends the rule only. Throws for an amount the node refuses.
function transferAmountToSend(recipient, amountVal, hasRule) {
    const amountNum = amountVal === "" ? NaN : Number(amountVal);
    if (!recipient || !amountVal || (amountNum === 0 && hasRule)) {
        return null;
    }
    // The node parses the text with Python int(): it refuses "1e3" and "1.0".
    if (!/^-?[0-9]+$/.test(amountVal)) {
        throw new Error("Amount must be a whole number in decimal digits.");
    }
    // The range of check_transfer in consensus/tx_checks.py.
    if (amountNum < 1 || amountNum > MAX_TAU_TRANSFER_AMOUNT) {
        throw new Error(`Amount must be between 1 and ${MAX_TAU_TRANSFER_AMOUNT}.`);
    }
    return amountVal.toString();
}

async function onSendTransaction() {
    if (!currentKeyPair) {
        log("No wallet loaded.", "error");
        return;
    }
    if (!isConnected) {
        log("Not connected to node.", "error");
        return;
    }

    // The draft names this key and its sequence number. A key change resets
    // `pendingSequence` for the new account, so the send must not go on.
    const keyPair = currentKeyPair;
    const keyChanged = () => {
        if (currentKeyPair === keyPair) return false;
        log("The wallet key changed during the send. Nothing was signed. Send again.", "error");
        return true;
    };

    let draft;
    try {
        draft = buildUserTxDraft();
    } catch (e) {
        log(e.message, "error");
        return;
    }
    if (draft.sequenceUnknown) {
        log("Warning: Using sequence 0 (balance info might be stale)", "warn");
    }
    const { payload, ruleText, shouldSendTransfer, recipient, amountVal, customInput } = draft;
    const ops = payload.operations;

    // --- Build Confirmation Summary ---
    let summaryText = `Please confirm your transaction:\n\n`;

    if (shouldSendTransfer) {
        // Try to find recipient name from address book if saved
        const recName = Object.keys(addressBook).find(name => addressBook[name] === recipient);
        summaryText += `🔹 Transfer:\n  Amount: ${amountVal}\n  To: ${recName ? `${recName} (${recipient.substring(0, 16)}...)` : recipient.substring(0, 24) + '...'}\n\n`;
    }

    if (ruleText) {
        summaryText += `📜 Rule attached:\n  ${ops["0"]}\n\n`;
    }

    if (customInput) {
        let count = 0;
        let customOpsText = '';
        for (const [k, v] of Object.entries(ops)) {
            // Skip rule (op 0) and the transfer list (op 1). Custom inputs are >= 13.
            if (k === "0" || k === "1") continue;
            count++;
            customOpsText += `  ${k}: ${v}\n`;
        }
        summaryText += `⚙️ Custom Operations: ${count} defined.\n${customOpsText}\n`;
    }

    try {
        if (ruleText) {
            const verdict = await checkRuleBeforeSend(payload);
            if (keyChanged()) return;
            if (verdict.state === "refused") {
                log(`The node refused the rule: ${verdict.text}`, "error");
                return;
            }
            summaryText += `🔎 Node check of the rule: ${verdict.text}\n\n`;
        }
    } catch (e) {
        log("Error checking the draft with the node: " + e.message, "error");
        console.error(e);
        return;
    }

    summaryText += `Sign and send this to the network?`;

    if (!await customConfirm(summaryText)) {
        log("Transaction cancelled by user.", "warn");
        return;
    }
    if (keyChanged()) return;

    try {
        // Anybody who holds a signed transaction can send it, so the wallet
        // signs only here, after the yes of the user. The dialog can stay
        // open for a long time, so the expiry time starts now.
        payload.expiration_time = Math.floor(Date.now() / 1000) + 300;
        const fullTx = signUserTx(payload, keyPair.priv);

        const cmd = "sendtx " + JSON.stringify(fullTx);
        sendRpc(cmd);
        log("Transaction sent.", "sent");

        // Optimistically increment sequence for subsequent rapid sends
        pendingSequence = payload.sequence_number + 1;

        // Auto-clear inputs
        txRecipient.value = '';
        txAmount.value = '';
        if (ruleEditor) ruleEditor.setValue('');
        if (customEditor) customEditor.setValue('');
        onDraftFieldEdited();

    } catch (e) {
        log("Error signing/sending tx: " + e.message, "error");
        console.error(e);
    }
}

// The unsigned user_tx of the send, built from the form. The rule check sends
// the same draft. Throws an Error that names the first problem.
function buildUserTxDraft() {
    const recipient = txRecipient.value.trim();
    // Strict recipient check moved below to allow rule-only txs without recipient if needed (or just rule + empty amount)
    // Amount should be string to handle large ints if needed, but for now value is fine
    // The backend expects strings in the list
    const amountVal = txAmount.value;

    // Check for rule existence again (hoisted from below)
    const ruleInputPreCheck = ruleEditor ? ruleEditor.getValue().trim() : txRule.value.trim();

    // Relax validation:
    // If Rule is present, Recipient and Amount are NOT strictly required (unless logic below enforces transfer).
    // If Rule is NOT present, Recipient and Amount ARE required.

    if (!ruleInputPreCheck) {
        if (!recipient) {
            throw new Error("Recipient required for transfer.");
        }
        if (!amountVal) {
            throw new Error("Amount required for transfer.");
        }
    } else {
        // Rule is present. 
        // We still surely need a recipient if the user INTENDS to transfer?
        // But logic below handles that: `if (recipient && amountVal && ...)`
        // So we can skip strict checks here.
    }
    // Get sequence: Use pendingSequence if available, otherwise fallback to UI stat.
    let seq = pendingSequence !== null ? pendingSequence : parseInt(statSequence.textContent);
    const sequenceUnknown = isNaN(seq);

    if (sequenceUnknown) {
        seq = 0; // Default or maybe we should fail?
        // Ideally we should have fetched it.
    }

    const senderPub = bytesToHex(currentKeyPair.pub);

    // Construct Operations
    const ops = {};

    // Prepare Rule Input first to check existence
    // const ruleInput = txRule.value.trim(); // Removed, using pre-check

    // 1. Transfer Logic
    const transferAmount = transferAmountToSend(
        recipient, amountVal, Boolean(ruleInputPreCheck)
    );
    const shouldSendTransfer = transferAmount !== null;
    if (shouldSendTransfer) {
        // "1" is transfer: [[from, to, amount]]
        ops["1"] = [[senderPub, recipient, transferAmount]];
    }

    // 2. Rule Logic
    if (ruleInputPreCheck) {
        const syntax = ruleSyntaxHints(ruleInputPreCheck);
        if (syntax.blocking.length) {
            throw new Error(`Invalid Rule Syntax: ${syntax.blocking.join(" ")} Correct it before sending.`);
        }
        // Allow comments in the UI, but strip them before sending to the node.
        // This is IMPORTANT because the current code joins lines with spaces,
        // and a '#' would comment out everything after it on the same line.
        const noComments = stripTauComments(ruleInputPreCheck);
        ops["0"] = noComments.split('\n').map(l => l.trim()).filter(Boolean).join(' ');
    }

    // 3. Custom Ops Logic
    const customInput = customEditor ? customEditor.getValue().trim() : txCustom.value.trim();
    if (customInput) {
        const lines = customInput.split('\n');
        for (let line of lines) {
            line = line.trim();
            if (!line) continue;

            const parts = line.split(':');
            if (parts.length < 2) {
                throw new Error(`Invalid custom op format: "${line}". Use Key:Value`);
            }
            const keyStr = parts[0].trim();
            // Re-join the rest in case value contained colons
            const valStr = parts.slice(1).join(':').trim();

            const kInt = parseInt(keyStr);
            if (isNaN(kInt)) {
                throw new Error(`Custom key must be an integer: "${keyStr}"`);
            }
            if (kInt < 13) {
                throw new Error(`Custom key must be >= 13 (streams 0-12 are reserved: i1 amount, i2 balance, i3/i4 from/to pubkeys, i5 timestamp, i6-i11 consensus, i12 sender pubkey): "${keyStr}"`);
            }
            ops[keyStr] = valStr;
        }
    }

    if (Object.keys(ops).length === 0) {
        throw new Error("Nothing to send. Specify recipient+amount OR a rule.");
    }

    // Fee limit: the max fee the sender will pay. The chain charges the actual
    // fee (sum of o9 consensus + o8 custom over eval steps) and rejects the tx
    // if it exceeds this cap. Default 10 matches the genesis base fee (o9).
    const feeLimitVal = txFeeLimit && txFeeLimit.value !== "" ? txFeeLimit.value : "10";
    const feeLimitNum = Number(feeLimitVal);
    if (!Number.isFinite(feeLimitNum) || !Number.isInteger(feeLimitNum) || feeLimitNum < 0) {
        throw new Error("Fee limit must be a non-negative integer.");
    }

    // Payload for the wire (what gets sent to the server)
    if (!Number.isInteger(tipHeight)) {
        throw new Error("Chain height unknown -- refresh the account before sending.");
    }
    const payload = {
        "tx_type": "user_tx",
        "sender_pubkey": senderPub,
        "sequence_number": seq,
        "expiration_time": Math.floor(Date.now() / 1000) + 300, // 5 mins
        "expire_at_height": tipHeight + DEFAULT_EXPIRY_BLOCKS,
        "operations": ops,
        "fee_limit": String(feeLimitNum)
    };
    return {
        payload,
        ruleText: ruleInputPreCheck,
        shouldSendTransfer,
        recipient,
        amountVal,
        customInput,
        sequenceUnknown,
    };
}

function signUserTx(payload, privKey) {
    // Build signing dict that mirrors server-side _get_signing_message_bytes exactly.
    // For user_tx the server constructs:
    //   {sender_pubkey, sequence_number, expiration_time, fee_limit, tx_type, operations}
    // Canonicalized with sorted keys, no whitespace separators.
    const signingDict = {
        "sender_pubkey": payload.sender_pubkey,
        "sequence_number": payload.sequence_number,
        "expiration_time": payload.expiration_time,
        "expire_at_height": payload.expire_at_height,
        "fee_limit": payload.fee_limit,
        "tx_type": "user_tx",
        "operations": payload.operations
    };

    const canonicalJson = canonicalize(signingDict);
    const msgBytes = new TextEncoder().encode(canonicalJson);
    const msgHash = sha256(msgBytes);
    const sig = bls.sign(msgHash, privKey);

    return {
        ...payload,
        "signature": bytesToHex(sig)
    };
}

// json.dumps escapes every UTF-16 unit outside 0x20..0x7E, and JSON.stringify does not.
function asciiJson(value) {
    return JSON.stringify(value).replace(/[\u007f-\uffff]/g,
        (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
}

// Helper to match Python's json.dumps(sort_keys=True, separators=(',', ':'))
function canonicalize(obj) {
    if (Array.isArray(obj)) {
        return '[' + obj.map((v) => (v === undefined ? 'null' : canonicalize(v))).join(',') + ']';
    }
    if (obj === null || typeof obj !== 'object') {
        return asciiJson(obj);
    }
    const keys = Object.keys(obj).sort();
    let str = '{';
    for (let i = 0; i < keys.length; i++) {
        const key = keys[i];
        if (i > 0) str += ',';
        str += asciiJson(key) + ':' + canonicalize(obj[key]);
    }
    str += '}';
    return str;
}

// Strip Tau comments while preserving #b and #x literals.
function stripTauComments(ruleText) {
    if (!ruleText) return "";
    return ruleText.split('\n').map(line => {
        let out = "";
        for (let i = 0; i < line.length; i++) {
            if (line[i] === '#') {
                const next = i + 1 < line.length ? line[i + 1].toLowerCase() : '';
                if (next === 'b' || next === 'x') {
                    out += '#';
                } else {
                    break; // Start of a real comment
                }
            } else {
                out += line[i];
            }
        }
        return out;
    }).join('\n');
}

// --- Rule check ---
// The JS checks below are instant hints only. Only the node gives a positive
// label: it compiles the rule with the Tau engine (`checktx`).

// The JS checks of the rule text. A `blocking` error is certain and stops the
// send. A hint can be wrong, so only the node judges it.
function ruleSyntaxHints(rule) {
    const blocking = [];
    const errors = [];
    if (!rule || !rule.trim()) return { blocking, hints: errors };
    // Validate the semantic rule text, not comments.
    const withoutComments = stripTauComments(rule);
    const trimmed = withoutComments.trim();

    // 1. Check: Must end with '.'
    if (!trimmed.endsWith('.')) {
        blocking.push("Rule must end with a period '.'.");
    }

    // 2. Check brackets
    const stack = [];
    const pairs = { ')': '(', ']': '[', '}': '{' };
    for (let char of withoutComments) {
        if (['(', '[', '{'].includes(char)) {
            stack.push(char);
        } else if ([')', ']', '}'].includes(char)) {
            if (stack.length === 0 || stack.pop() !== pairs[char]) {
                blocking.push(`Mismatched closing bracket '${char}'.`);
            }
        }
    }
    if (stack.length > 0) blocking.push(`Unclosed brackets: ${stack.join(', ')}.`);

    // 3. Check invalid chars
    const allowedChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_[]()='&|!<>+-*/%^: \t\n\r{}#?,.";
    for (let char of withoutComments) {
        if (!allowedChars.includes(char)) {
            errors.push(`Invalid character '${char}'.`);
        }
    }

    // 4. Basic operator checks
    const tokens = trimmed.split(/\s+/).filter(t => t);
    const operators = new Set(["&&", "||", "&", "|", "=", "->", "<-", "<->"]);
    if (tokens.length > 0) {
        if (operators.has(tokens[0])) errors.push(`Rule cannot start with operator: '${tokens[0]}'.`);
        if (operators.has(tokens[tokens.length - 1])) errors.push(`Rule cannot end with operator: '${tokens[tokens.length - 1]}'.`);
    }

    // 5. Check for consecutive operands (garbage words)
    // Identify words/identifiers and check if two appear without an operator between them (unless first is keyword).
    const keywords = new Set(["always", "eventually", "next", "future", "tau", "forall", "exists", "release", "until", "ex"]);
    const reWord = /[a-zA-Z0-9_#]+/g;
    let match;
    const words = [];
    while ((match = reWord.exec(withoutComments)) !== null) {
        words.push({ text: match[0], index: match.index, end: match.index + match[0].length });
    }

    for (let i = 0; i < words.length - 1; i++) {
        const curr = words[i];
        const next = words[i + 1];

        // Check text between them
        const substring = withoutComments.slice(curr.end, next.index);

        // If there is ONLY whitespace between two identifiers, it's suspicious unless one of them is a keyword.
        if (!substring.trim()) {
            if (!keywords.has(curr.text) && !keywords.has(next.text)) {
                errors.push(`Unexpected sequence: '${curr.text} ${next.text}'. Missing operator?`);
                break; // One error is enough
            }
        }
    }

    // 6. Heuristic for meaningful content (Backup check)
    if (blocking.length === 0 && errors.length === 0) {
        const hasOperator = ['=', ':=', '->', '<-', '<->'].some(op => withoutComments.includes(op));
        const firstWord = tokens[0] ? tokens[0].split(/[^\w]/)[0] : "";
        const startsWithKeyword = keywords.has(firstWord);
        if (!hasOperator && !startsWithKeyword) {
            errors.push("Rule must contain an assignment/operator or start with a keyword (always, tau, etc).");
        }
    }

    return { blocking, hints: errors };
}

const RULE_CHECK_DELAY_MS = 800;
// checktx is an expensive RPC: the node allows a burst of 2, then one each 2 s.
const RULE_CHECK_MIN_GAP_MS = 2000;
// Other expensive RPCs share that bucket. A retry waits for a full burst.
const RULE_CHECK_RETRIES = 3;
const RULE_CHECK_RETRY_CODES = new Set(["RATE_LIMITED", "BUSY"]);
const RULE_CHECK_SEND_WAIT_MS = 30000;
const RULE_CHECK_ACCEPTED_TITLE =
    "The node compiled the rule. The node checks the rule again when you send it.";
// Refusal codes about the rule text. Other refusals leave the rule not checked.
const RULE_REFUSAL_CODES = new Set([
    "CLAUSE_SHAPE", "RULE_FRAGMENT", "TEMPORAL_REFERENCE", "TEMPORAL_CONSENSUS_RULE",
    "WIDTH_MISMATCH", "UNSCOPED_USER_RULE", "RULE_BUDGET", "MIXED_OUTPUT_RULE",
    "RULE_WITH_TRANSFERS", "RULE_CHANGE_NEEDS_APPROVAL",
]);
// Rule refusal codes whose cause is also a draft value, the transfers or the
// sender key. The label stays "refused", but an edit of the form checks again.
const RULE_REFUSAL_FORM_CODES = new Set([
    "RULE_WITH_TRANSFERS", "UNSCOPED_USER_RULE", "RULE_CHANGE_NEEDS_APPROVAL",
]);
// Refusal codes about a form field, so an edit of the form checks again.
// TX_REJECTED and TX_INVALID count here only when the text names no rule.
const RULE_CHECK_FORM_CODES = new Set([
    "INSUFFICIENT_FUNDS", "INVALID_SEQUENCE", "FEE_LIMIT_TOO_LOW", "TX_EXPIRED",
    "INVALID_PARAMS", "TX_TOO_LARGE", "TX_REJECTED", "TX_INVALID",
]);
// The answer of a node whose checktx takes no draft.
const OLDER_NODE_MESSAGE = "Missing 'signature' in transaction.";
const RULE_STATUS_COLORS = {
    "accepted": "green",
    "refused": "red",
    "syntax": "red",
    "not-checked": "#b45309",
    "pending": "gray",
};

// Each edit and send check makes a new `nonce`, so an older answer is dropped.
let ruleCheck = {
    nonce: 0,
    timer: null,
    lastSentAt: -Infinity,
    retries: 0, // of the current nonce, after RATE_LIMITED or BUSY
    inFlight: [], // { index, nonce, resolve }: one per checktx request without a reply
    hints: null,
    result: null, // { state, text, title?, local?, retry?, draft?, olderNode? }
};

function currentRuleText() {
    return ruleEditor ? ruleEditor.getValue() : txRule.value;
}

// `local`: a reason of the wallet. A connection or a key change can remove it.
function ruleNotChecked(reason, local = false) {
    return { state: "not-checked", text: `Not checked: ${reason}`, local };
}

// The label of the reply to a checktx request. A refusal text stays plain text.
function ruleCheckVerdict(env) {
    if (!env || typeof env !== "object") {
        return ruleNotChecked("the node gave no answer that the wallet can read.");
    }
    if (env.status === "ok") {
        if (env.command === "checktx") {
            return { state: "accepted", text: "Checked by the node", title: RULE_CHECK_ACCEPTED_TITLE };
        }
        return ruleNotChecked(`the node answered '${env.command}'.`);
    }
    const error = (env.error && typeof env.error === "object") ? env.error : {};
    const code = typeof error.code === "string" ? error.code : "";
    const message = typeof error.message === "string" && error.message
        ? error.message : "The node gave no reason.";
    if (code === "INVALID_PARAMS" && message === OLDER_NODE_MESSAGE) {
        return {
            ...ruleNotChecked("this node is too old to check a rule before you sign the transaction."),
            olderNode: true,
        };
    }
    const aboutRule = RULE_REFUSAL_CODES.has(code)
        || ((code === "TX_REJECTED" || code === "TX_INVALID") && /\brule\b/i.test(message));
    if (aboutRule) {
        const refused = { state: "refused", text: message, title: code };
        if (RULE_REFUSAL_FORM_CODES.has(code)) refused.draft = true;
        return refused;
    }
    const verdict = ruleNotChecked(code ? `${message} (${code})` : message);
    if (RULE_CHECK_RETRY_CODES.has(code)) verdict.retry = true;
    if (RULE_CHECK_FORM_CODES.has(code)) verdict.draft = true;
    return verdict;
}

function renderRuleStatus() {
    const result = ruleCheck.result;
    if (!result) {
        ruleValidationStatus.textContent = "";
        ruleValidationStatus.title = "";
        ruleValidationStatus.style.color = "";
        return;
    }
    const hints = ruleCheck.hints ? ruleCheck.hints.hints : [];
    const end = /[.!?]$/.test(result.text) ? "" : ".";
    ruleValidationStatus.textContent = result.text + (hints.length ? `${end} Hint: ${hints.join(" ")}` : "");
    ruleValidationStatus.title = result.title || "";
    ruleValidationStatus.style.color = RULE_STATUS_COLORS[result.state];
}

function onRuleEdited() {
    ruleCheck.nonce++;
    ruleCheck.retries = 0;
    clearTimeout(ruleCheck.timer);
    ruleCheck.timer = null;
    const rule = currentRuleText();
    ruleCheck.hints = ruleSyntaxHints(rule);
    if (!rule.trim()) {
        ruleCheck.result = null;
    } else if (ruleCheck.hints.blocking.length) {
        ruleCheck.result = {
            state: "syntax",
            text: `Syntax error: ${ruleCheck.hints.blocking.join(" ")} Not checked by the node.`,
        };
    } else {
        ruleCheck.result = { state: "pending", text: "Waiting to check the rule with the node." };
        scheduleRuleCheck(RULE_CHECK_DELAY_MS);
    }
    renderRuleStatus();
}

function recheckRuleIfNotChecked() {
    if (ruleCheck.result && ruleCheck.result.local) onRuleEdited();
}

// `draft`: the form gave the reason, so an edit of the form checks again.
// The mark stays on the wait, so each edit restarts the pause.
function onDraftFieldEdited() {
    if (!ruleCheck.result || !ruleCheck.result.draft) return;
    onRuleEdited();
    if (ruleCheck.result && ruleCheck.result.state === "pending") ruleCheck.result.draft = true;
}

function scheduleRuleCheck(delay) {
    const nonce = ruleCheck.nonce;
    clearTimeout(ruleCheck.timer);
    ruleCheck.timer = setTimeout(() => runRuleCheck(nonce), delay);
}

// The unsigned draft of the send, or the reason why there is none.
function ruleCheckDraft() {
    if (!socket || !isConnected) return { reason: ruleNotChecked("no connection to a node.", true) };
    if (!currentKeyPair) return { reason: ruleNotChecked("no wallet key.", true) };
    try {
        return { draft: buildUserTxDraft().payload };
    } catch (e) {
        return { reason: { ...ruleNotChecked(e.message, true), draft: true } };
    }
}

async function runRuleCheck(nonce) {
    if (nonce !== ruleCheck.nonce) return;
    ruleCheck.timer = null;
    const gap = ruleCheck.lastSentAt + RULE_CHECK_MIN_GAP_MS - Date.now();
    if (gap > 0) {
        scheduleRuleCheck(gap);
        return;
    }
    const { draft, reason } = ruleCheckDraft();
    if (reason) {
        ruleCheck.result = reason;
        renderRuleStatus();
        return;
    }
    ruleCheck.result = { state: "pending", text: "Checking the rule with the node." };
    renderRuleStatus();
    const verdict = await sendRuleCheck(draft, nonce);
    if (verdict.retry && nonce === ruleCheck.nonce && ruleCheck.retries < RULE_CHECK_RETRIES) {
        ruleCheck.retries++;
        const delay = RULE_CHECK_MIN_GAP_MS * 2 ** ruleCheck.retries;
        const end = /[.!?]$/.test(verdict.text) ? "" : ".";
        ruleCheck.result = { ...verdict, text: `${verdict.text}${end} Asking again in ${delay / 1000} s.` };
        renderRuleStatus();
        scheduleRuleCheck(delay);
    }
}

function settleRuleCheck(entry, verdict) {
    if (entry.nonce === ruleCheck.nonce) {
        ruleCheck.result = verdict;
        renderRuleStatus();
    }
    entry.resolve(verdict);
}

// The verdict of the node, or "not checked" when the connection closes.
function sendRuleCheck(draft, nonce) {
    return new Promise((resolve) => {
        ruleCheck.lastSentAt = Date.now();
        Promise.resolve(sendRpc("checktx " + JSON.stringify(draft))).then((index) => {
            const entry = { index, nonce, resolve };
            if (Number.isInteger(index)) ruleCheck.inFlight.push(entry);
            else settleRuleCheck(entry, ruleNotChecked("no connection to a node.", true));
        });
    });
}

// The node answers the requests of one connection in order, each one time.
// So the reply with the index of a checktx request is its answer.
function onRuleCheckReply(index, env) {
    const at = ruleCheck.inFlight.findIndex((entry) => entry.index === index);
    if (at < 0) return;
    const [entry] = ruleCheck.inFlight.splice(at, 1);
    settleRuleCheck(entry, ruleCheckVerdict(env));
}

function onRuleCheckConnectionClosed() {
    for (const entry of ruleCheck.inFlight.splice(0)) {
        settleRuleCheck(entry, ruleNotChecked("no connection to a node.", true));
    }
    // The next connection can go to a node that takes a draft.
    if (ruleCheck.result && ruleCheck.result.olderNode) {
        ruleCheck.result = ruleNotChecked("no connection to a node.", true);
        renderRuleStatus();
    }
}

// The send checks its own draft. A late answer updates the label.
async function checkRuleBeforeSend(draft) {
    ruleCheck.nonce++;
    clearTimeout(ruleCheck.timer);
    ruleCheck.timer = null;
    const nonce = ruleCheck.nonce;
    ruleCheck.result = { state: "pending", text: "Checking the rule with the node." };
    renderRuleStatus();
    let timer = null;
    const late = new Promise((resolve) => {
        timer = setTimeout(() => resolve(null), RULE_CHECK_SEND_WAIT_MS);
    });
    const verdict = await Promise.race([sendRuleCheck(draft, nonce), late]);
    clearTimeout(timer);
    if (verdict) return verdict;
    const noAnswer = ruleNotChecked(`the node gave no answer in ${RULE_CHECK_SEND_WAIT_MS / 1000} s.`);
    if (nonce === ruleCheck.nonce) {
        ruleCheck.result = noAnswer;
        renderRuleStatus();
    }
    return noAnswer;
}
// --- End of the rule check ---

function generateRandomTauRule() {
    // Streams 0..11 are protocol-reserved (see tau_defs.RESERVED_STREAMS):
    // i1 = transfer amount (bv[24]), i2 = balance (MOCKED to 0 at apply — rule
    // text reading i2 is hard-rejected at admission), i3/i4 = from/to pubkeys
    // (bv[384]), i5 = timestamp, i12 = sender pubkey, o0..o11 = consensus/policy/
    // fee outputs. Generated demo rules read only the bv[24] amount input (i1)
    // and write only to FREE output streams (>= o12), or they would be rejected
    // or clash with the live engine's per-stream bit-width typing.
    const RESERVED_MAX_IDX = 11;

    const randOut = () => (RESERVED_MAX_IDX + 1) + Math.floor(Math.random() * 10); // o12..o21
    const randIn = () => 1; // only i1 (amount) is a rule-readable bv[24] value input
    const outA = randOut();
    const outB = randOut();
    const inA = randIn();
    const inB = randIn();
    const inC = randIn();
    const sh1 = 1 + Math.floor(Math.random() * 7);
    const sh2 = 1 + Math.floor(Math.random() * 7);
    const bit = Math.floor(Math.random() * 2);

    const hx = (n) => `{ #x${n.toString(16).padStart(2, '0')} }:bv[24]`;

    const templates = [
        () => [
            `# Example 1 - Constant flag output (sanity test)`,
            `# Writes a stable 0/1 into an unused output stream every step.`,
            `always (o${outA}[t]:bv[24] = ${hx(bit)}).`
        ].join('\n'),

        () => [
            `# Example 2 - Threshold gate (classifier-like)`,
            `# If i${inA}+i${inB} >= 0x80 then output 1 else 0 (bv[24]).`,
            `always ( ((i${inA}[t]:bv[24] + i${inB}[t]:bv[24]) >= ${hx(0x80)} && o${outA}[t]:bv[24] = ${hx(1)}) || ((i${inA}[t]:bv[24] + i${inB}[t]:bv[24]) < ${hx(0x80)} && o${outA}[t]:bv[24] = ${hx(0)}) ).`
        ].join('\n'),

        () => [
            `# Example 3 - Feature extraction (bit shifts + combine)`,
            `# Produces an 8-bit feature deterministically from two inputs.`,
            `always ( o${outA}[t]:bv[24] = (i${inA}[t]:bv[24] >> ${hx(sh1)}) + (i${inB}[t]:bv[24] << ${hx(sh2)}) ).`
        ].join('\n'),

        () => [
            `# Example 4 - Multiple outputs`,
            `# Two deterministic arithmetic relations in one rule.`,
            `always ( (o${outA}[t]:bv[24] = i${inA}[t]:bv[24] + i${inB}[t]:bv[24]) && (o${outB}[t]:bv[24] = i${inC}[t]:bv[24] - i${inB}[t]:bv[24]) ).`
        ].join('\n'),

        () => [
            `# Example 5 - "Network" style rule with a score gate`,
            `# Computes one gate and outputs:`,
            `# - o${outA}[t] allow flag (bv[24])`,
            `# - o${outB}[t] risk-ish score (bv[24])`,
            `# Two-way branch on the score, each case setting both outputs.`,
            `always (`,
            `  ((((i${inA}[t]:bv[24] * ${hx(0x03)}) + (i${inB}[t]:bv[24] * ${hx(0x02)})) >= ${hx(0x80)})`,
            `    ? (o${outA}[t]:bv[24] = ${hx(1)} && o${outB}[t]:bv[24] = ${hx(0xC8)})`,
            `    : (o${outA}[t]:bv[24] = ${hx(0)} && o${outB}[t]:bv[24] = ${hx(0x32)}) )`,
            `).`
        ].join('\n'),
    ];

    return templates[Math.floor(Math.random() * templates.length)]();
}

// --- Wallet Management Functions ---


function loadSavedWallets() {
    try {
        const stored = localStorage.getItem('tau_saved_wallets');
        if (stored) {
            savedWallets = JSON.parse(stored);
        }
    } catch (e) {
        console.error("Failed to load wallets", e);
    }
    updateWalletList();
}

function updateWalletList() {
    // Clear options except first
    while (walletSelect.options.length > 1) {
        walletSelect.remove(1);
    }

    Object.keys(savedWallets).forEach(name => {
        const opt = document.createElement('option');
        opt.value = name;
        opt.textContent = name;
        walletSelect.appendChild(opt);
    });
}

function onWalletSelect() {
    const name = walletSelect.value;
    if (!name) {
        btnDeleteWallet.disabled = true;
        return;
    }

    // Switch to selected wallet
    const wallet = savedWallets[name];
    if (wallet) {
        try {
            const privKey = hexToBytes(wallet.priv);
            const pubKey = bls.getPublicKey(privKey);
            setWallet(privKey, pubKey);
            btnDeleteWallet.disabled = false;
            log(`Switched to wallet: ${name}`);
        } catch (e) {
            log("Error loading wallet key: " + e.message, "error");
        }
    }
}

async function saveCurrentWallet() {
    if (!currentKeyPair) {
        log("No wallet to save.", "error");
        return;
    }
    const name = walletNameInput.value.trim();
    if (!name) {
        log("Please enter a wallet name.", "error");
        return;
    }

    if (savedWallets[name]) {
        if (!await customConfirm(`Overwrite wallet "${name}"?`)) return;
    }

    const pubhex = bytesToHex(currentKeyPair.pub);
    const existingName = Object.keys(savedWallets).find(k => savedWallets[k].pub === pubhex && k !== name);
    if (existingName) {
        if (!await customConfirm(`Warning: This wallet is already saved as "${existingName}". Save it again as "${name}"?`)) {
            return;
        }
    }

    savedWallets[name] = {
        priv: bytesToHex(currentKeyPair.priv),
        pub: pubhex
    };

    localStorage.setItem('tau_saved_wallets', JSON.stringify(savedWallets));

    updateWalletList();
    walletSelect.value = name; // Select it
    btnDeleteWallet.disabled = false;

    walletNameInput.value = "";
    saveWalletArea.style.display = "none";
    log(`Wallet "${name}" saved.`);
}

async function deleteSelectedWallet() {
    const name = walletSelect.value;
    if (!name || !savedWallets[name]) return;

    if (await customConfirm(`Delete wallet "${name}"?`)) {
        delete savedWallets[name];
        localStorage.setItem('tau_saved_wallets', JSON.stringify(savedWallets));
        updateWalletList();
        walletSelect.value = "";
        btnDeleteWallet.disabled = true;
        log(`Wallet "${name}" deleted.`);
    }
}

// --- Address Book Functions ---

function loadAddressBook() {
    try {
        const stored = localStorage.getItem('tau_address_book');
        if (stored) {
            addressBook = JSON.parse(stored);
        }
    } catch (e) {
        console.error("Failed to load address book", e);
    }
    renderAddressBook();
}

async function saveContact() {
    const name = contactNameInput.value.trim();
    const pubkey = contactPubkeyInput.value.trim();

    if (!name || !pubkey) {
        log("Contact name and public key are required.", "error");
        return;
    }

    // Quick hex validation
    if (!/^[0-9a-fA-F]+$/.test(pubkey) || pubkey.length < 64) {
        log("Public key must be a valid hex string of at least 64 chars.", "error");
        return;
    }

    if (addressBook[name]) {
        if (!await customConfirm(`Overwrite contact "${name}"?`)) return;
    }

    // Check for duplicate pubkey under a different name
    const existingName = Object.keys(addressBook).find(k => addressBook[k] === pubkey && k !== name);
    if (existingName) {
        if (!await customConfirm(`Warning: This public key is already saved as "${existingName}". Save it again as "${name}"?`)) {
            return;
        }
    }

    addressBook[name] = pubkey;
    localStorage.setItem('tau_address_book', JSON.stringify(addressBook));

    contactNameInput.value = "";
    contactPubkeyInput.value = "";
    log(`Contact "${name}" saved.`);

    renderAddressBook();
}

async function deleteContact(name) {
    if (await customConfirm(`Delete contact "${name}"?`)) {
        delete addressBook[name];
        localStorage.setItem('tau_address_book', JSON.stringify(addressBook));
        log(`Contact "${name}" deleted.`);
        renderAddressBook();
    }
}

function renderAddressBook() {
    contactsListDiv.innerHTML = '';
    const keys = Object.keys(addressBook);

    if (keys.length === 0) {
        contactsListDiv.innerHTML = '<p style="color: #aaa; margin: 0; font-style: italic;">No contacts saved.</p>';
        return;
    }

    keys.sort().forEach(name => {
        const pubkey = addressBook[name];

        const item = document.createElement('div');
        item.style.display = 'flex';
        item.style.justifyContent = 'space-between';
        item.style.alignItems = 'center';
        item.style.borderBottom = '1px solid #444';
        item.style.padding = '8px 4px';

        const info = document.createElement('div');
        info.style.overflow = 'hidden';
        info.style.textOverflow = 'ellipsis';
        info.style.whiteSpace = 'nowrap';
        info.style.marginRight = '10px';
        info.innerHTML = `<strong>${name}</strong> <span style="color:#888; font-size: 0.85em; margin-left:10px;" title="${pubkey}">${pubkey.substring(0, 16)}...</span>`;

        const actions = document.createElement('div');

        const btnFill = document.createElement('button');
        btnFill.className = 'btn-sm btn-outline-primary';
        btnFill.style.marginRight = '5px';
        btnFill.textContent = 'Use';
        btnFill.title = 'Fill in Recipient field';
        btnFill.onclick = () => {
            txRecipient.value = pubkey;
            onDraftFieldEdited();
            // Scroll to TX panel assuming they want to send now
            document.getElementById('tx-panel').scrollIntoView({ behavior: 'smooth' });
            log(`Recipient set to ${name}.`);
        };

        const btnDel = document.createElement('button');
        btnDel.className = 'btn-sm danger-btn';
        btnDel.textContent = 'Del';
        btnDel.onclick = () => deleteContact(name);

        actions.appendChild(btnFill);
        actions.appendChild(btnDel);

        item.appendChild(info);
        item.appendChild(actions);
        contactsListDiv.appendChild(item);
    });




    // Update the dropdown any time the address book is re-rendered
    updateKnownAccounts();
}

// --- Utils ---
function log(msg, type = 'info') {
    const div = document.createElement('div');
    div.classList.add('log-entry', type);

    const time = document.createElement('span');
    time.classList.add('time');
    time.textContent = new Date().toLocaleTimeString();

    div.appendChild(time);
    div.appendChild(document.createTextNode(msg));

    logsDiv.appendChild(div);
    logsDiv.scrollTop = logsDiv.scrollHeight;
}

init();

// --- Rule Templates ---
//
// O5 POLICY TEMPLATES ARE CLAUSES
// -------------------------------
// Every o5 template below is one `always ( ... ).` unit that the node registers
// as a clause of the account that submits it. A clause is evaluated on its own,
// and only for transfers sent by its owner, so it carries NO sender guard:
// never mention i12, just write the policy. A new clause from the same account
// replaces the registered one.
//
// A clause must assign o5 on both branches of a `? :`, type every stream
// mention as `xN[t]:bv[W]` (i1 and o5 at bv[24], i5 at bv[64], pubkey streams
// at bv[384], approval slots i18..i25 at bv[384]), write constants as `#x` hex
// of the stream's width, read at least one input stream, and stay within 32
// comparisons. i13-i15 are consensus streams and i18-i25 are approval slots, so
// custom inputs for a clause start at i26, because i16 is host-fed when the cooldown stream is on
// and a parked approval request takes custom inputs from key 26 up (attach them via Custom op key 26+).
//
// Fee (o8) rules are the opposite: they accumulate on the shared interpreter, so
// they must have the form always ( (i12[t]:bv[384] = { #x<your pubkey> }:bv[384]) -> ( ... ) ).
const ruleTemplates = {
    "Block all transfers": `# ---------------------------------------------------------
# BLOCK ALL TRANSFERS FROM MY ACCOUNT
# ---------------------------------------------------------
# This clause blocks every outgoing transfer from the account that
# submits it. A clause must read at least one input, and a condition
# that is always true is dropped by the engine, so the rule tests
# "amount above zero"; a zero-amount transfer is invalid anyway.
#
# i1[t]  : The amount being transferred (bv[24]).
# o5[t]  : User-policy signal (bv[24]: 0 = block, 1 = allow). Consensus-enforced.
# ---------------------------------------------------------
always ((i1[t]:bv[24] > { #x000000 }:bv[24]) ? (o5[t]:bv[24] = { #x000000 }:bv[24]) : (o5[t]:bv[24] = { #x000001 }:bv[24])).`,

    "Recipient whitelist (only send to approved address)": `# ---------------------------------------------------------
# RECIPIENT WHITELIST
# ---------------------------------------------------------
# Transfers from your account are allowed only when the recipient
# (i4) is the approved address; everything else is blocked.
#
# i4[t]  : The recipient's real public key (bv[384]), enforced at consensus.
# o5[t]  : Policy signal (bv[24]: 0 = block, 1 = allow)
# ---------------------------------------------------------
# Replace the key with the ALLOWED recipient's 96-character public key hex.
always ((i4[t]:bv[384] = { #x222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222 }:bv[384]) ? (o5[t]:bv[24] = { #x000001 }:bv[24]) : (o5[t]:bv[24] = { #x000000 }:bv[24])).`,

    "Limit transfers to max 5000": `# ---------------------------------------------------------
# LIMIT TRANSFERS FROM MY ACCOUNT TO MAX 5000
# ---------------------------------------------------------
# Any outgoing transfer from your account above 5000 (#x001388) is
# blocked.
#
# i1[t]  : The amount being transferred (bv[24], max 16777215).
# o5[t]  : Policy signal (bv[24]: 0 = block if limit exceeded, 1 = allow)
# ---------------------------------------------------------
always ((i1[t]:bv[24] > { #x001388 }:bv[24]) ? (o5[t]:bv[24] = { #x000000 }:bv[24]) : (o5[t]:bv[24] = { #x000001 }:bv[24])).`,

    "Require a specific custom input": `# ---------------------------------------------------------
# REQUIRE TWO-FACTOR / CUSTOM DATA
# ---------------------------------------------------------
# Every transfer from your account must carry a specific custom data
# payload. This acts like a secret password that must be present.
#
# i26[t] : Your custom input data. Attach it via Custom op key 26
#          (keys 13-15 and 18-25 are reserved for the node).
#          In this example we expect the token 0x4142 ('AB').
# o5[t]  : Policy signal (bv[24]: 0 = block, 1 = allow)
# ---------------------------------------------------------
# NOTE: every rule that reads i26 must agree on its bit-width (bv[24] here).
always ((!(i26[t]:bv[24] = { #x004142 }:bv[24])) ? (o5[t]:bv[24] = { #x000000 }:bv[24]) : (o5[t]:bv[24] = { #x000001 }:bv[24])).`,

    "Tiered co-signatures (auth bot / scanner / partner)": `# ---------------------------------------------------------
# TIERED CO-SIGNATURES
# ---------------------------------------------------------
# Requires a chain with co-signature approvals activated -- check with
# \`getapprovalslots <your address>\`.
#
# Over 1,000   -> your auth bot must co-sign
# Over 10,000  -> auth bot AND security scanner
# Over 100,000 -> auth bot, scanner AND your partner
#
# The requirements ACCUMULATE because any true disjunct blocks: a 200,000
# transfer fails the partner test, and once the partner signs it also has to
# pass the scanner test, then the auth test.
#
# i1[t]        : amount being transferred (bv[24])
# i18/i19/i20  : approval slots, bv[384]. The node writes an approver's PUBLIC
#                KEY here only after verifying a signed vote from them; an
#                unfilled slot reads 0, which no key equals. You cannot write
#                these yourself -- that is the whole point.
# o5[t]        : policy signal (bv[24]: 0 = block, 1 = allow)
# ---------------------------------------------------------
# Replace each #xaaaa/#xbbbb/#xcccc with the approver's 96-char public key.
# Send a gated transfer with:
#   tau-testnet approval request --key me --to <pk> --amount 50000 --auto
always ( ( (i1[t]:bv[24] > { #x0186a0 }:bv[24] && !(i20[t]:bv[384] = {#xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc}:bv[384]))
 || (i1[t]:bv[24] > { #x002710 }:bv[24] && !(i19[t]:bv[384] = {#xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb}:bv[384]))
 || (i1[t]:bv[24] > { #x0003e8 }:bv[24] && !(i18[t]:bv[384] = {#xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}:bv[384])) )
    ? (o5[t]:bv[24] = { #x000000 }:bv[24])
    : (o5[t]:bv[24] = { #x000001 }:bv[24]) ).`,

    "Single co-signer above a limit": `# ---------------------------------------------------------
# ONE CO-SIGNER ABOVE A LIMIT
# ---------------------------------------------------------
# The simplest useful co-signature policy, and the working replacement
# for the "Time-Decaying Multi-Signature Vault" template, which put the
# co-signer on i14 -- a RESERVED consensus stream that every ingest site
# rejects, so that template could never be deployed.
#
# Anything over 1,000 needs a signed vote from the named co-signer. Under that,
# transfers behave normally and NOBODY is notified.
#
# i1[t]  : amount being transferred (bv[24])
# i18[t] : approval slot, bv[384]. The node writes the co-signer's public key
#          here only after verifying their signed vote. Sender-writable streams
#          cannot do this job: you would just fill it in yourself.
# o5[t]  : policy signal (bv[24]: 0 = block, 1 = allow)
# ---------------------------------------------------------
always ( (i1[t]:bv[24] > { #x0003e8 }:bv[24]
   && !(i18[t]:bv[384] = {#xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}:bv[384]))
    ? (o5[t]:bv[24] = { #x000000 }:bv[24])
    : (o5[t]:bv[24] = { #x000001 }:bv[24]) ).`,

    "Time-locked (Block transfers before time X)": `# ---------------------------------------------------------
# TIME-LOCKED WALLET
# ---------------------------------------------------------
# This clause freezes all outgoing transfers from your account
# until a specific blockchain timestamp has passed.
#
# i5[t]  : The current block timestamp (Unix epoch, bv[64]).
# o5[t]  : Policy signal (bv[24]: 0 = block, 1 = allow)
# ---------------------------------------------------------
# Change #x0000000065920080 (1704067200) to your target Unix timestamp in hex.
always ((i5[t]:bv[64] < { #x0000000065920080 }:bv[64]) ? (o5[t]:bv[24] = { #x000000 }:bv[24]) : (o5[t]:bv[24] = { #x000001 }:bv[24])).`,

    "Time-Decaying Multi-Signature Vault (NOT DEPLOYABLE)": `# ---------------------------------------------------------
# TIME-DECAYING MULTI-SIGNATURE VAULT -- CANNOT BE DEPLOYED
# ---------------------------------------------------------
# KEPT AS A WARNING, NOT AS A TEMPLATE. It puts the co-signer's key on i14,
# which is a RESERVED consensus stream (proposer stake): every ingest site
# rejects a transaction that writes it, and a rule that types it can pin a
# conflicting bitvector width process-wide. This never worked.
#
# Use "Single co-signer above a limit" instead: an approval slot
# (i18..i25) is the stream a third party can fill and you cannot, which is
# exactly what a co-signature needs.
# ---------------------------------------------------------
# ORIGINAL TEXT BELOW, FOR REFERENCE ONLY, COMMENTED OUT:
# ---------------------------------------------------------
# TIME-DECAYING MULTI-SIGNATURE VAULT
# ---------------------------------------------------------
# This sophisticated contract requires a Co-Signer to approve
# transactions, but ONLY before a specific expiration timestamp.
# After the timestamp passes, the primary wallet owner regains
# full independent control of the funds.
#
# Useful for temporal escrows, trust funds, or security setups
# where you want backup control to expire after a certain date.
#
# i5[t]  : The current block timestamp (bv[64]).
# i14[t] : Co-Signer's public key, supplied as custom input via Custom
#          op key 14 (bv[384]).
# o5[t]  : Policy signal (bv[24]: 0 = block, 1 = allow)
# ---------------------------------------------------------
# always (
#   (i5[t]:bv[64] < { #x000000006b49d200 }:bv[64]
#    && !(i14[t]:bv[384] = { <co-signer public key> }:bv[384]))
#   ? o5[t]:bv[24] = { #x000000 }:bv[24] : o5[t]:bv[24] = { #x000001 }:bv[24]
# ).`,

    "Temporary Spending Limit": `# ---------------------------------------------------------
# TEMPORARY SPENDING LIMIT STRATEGY
# ---------------------------------------------------------
# This clause enforces different transfer ceilings based on the
# current time. Before the designated timestamp, the account
# has a high spending limit (e.g., 5,000). After the timestamp
# expires, the spending limit permanently drops to a lower
# threshold (e.g., 500).
#
# i1[t]  : The amount being transferred (bv[24]).
# i5[t]  : The current block timestamp (bv[64]).
# o5[t]  : Policy signal (bv[24]: 0 = block transaction, 1 = allow)
# ---------------------------------------------------------
# The timestamp 1800000000 is #x000000006b49d200; 5000 is #x001388; 500 is #x0001f4.
always (
  # Phase 1: high limit (5000) before the timestamp
  (i5[t]:bv[64] < { #x000000006b49d200 }:bv[64] && i1[t]:bv[24] > { #x001388 }:bv[24]) ? (o5[t]:bv[24] = { #x000000 }:bv[24]) :
    # Phase 2: low limit (500) from the timestamp on
    ((!(i5[t]:bv[64] < { #x000000006b49d200 }:bv[64]) && i1[t]:bv[24] > { #x0001f4 }:bv[24]) ? (o5[t]:bv[24] = { #x000000 }:bv[24]) : (o5[t]:bv[24] = { #x000001 }:bv[24]))
).`,

    "Escrow Contract": `# ---------------------------------------------------------
# ESCROW CONTRACT (3rd PARTY ARBITER)
# ---------------------------------------------------------
# This clause implements an Escrow mechanism on the account that
# submits it. Funds from the Escrow Account remain locked (o5 = 0)
# unless the release signal is attached to the transfer.
#
# Input Streams:
# i26[t] : Custom input carrying the Arbiter's approval signal, attached
#          via Custom op key 26 (bv[24]; provide 1 to release). The
#          sender supplies this value, so it is only as trustworthy as
#          whoever holds the account's key.
#
# Output Stream:
# o5[t]  : Policy signal (bv[24]: 0 = keep locked, 1 = release).
# ---------------------------------------------------------
always (
  (!(i26[t]:bv[24] = { #x000001 }:bv[24]))
  ? (o5[t]:bv[24] = { #x000000 }:bv[24]) : (o5[t]:bv[24] = { #x000001 }:bv[24])
).`,

    "2FA for High Value Transfers": `# ---------------------------------------------------------
# 2FA FOR HIGH VALUE TRANSFERS (Bank Security Model)
# ---------------------------------------------------------
# This clause mimics a real-world bank account security feature.
# It is extremely clear to non-technical users:
# 
# Small, everyday transfers (up to 1,000 coins) process normally.
# However, any transfer strictly greater than 1,000 coins REQUIRES
# a 2-Factor Authentication (2FA) token to be included in the
# transaction's Custom Operations.
#
# NOTE ON SECURITY: In a production environment, this constant 
# would be a cryptographic hash (e.g., SHA-256), and the user
# would provide the pre-image. For this readable community demo, 
# we use a simple numeric token 9999 (#x00270f).
#
# i1[t]  : The amount being transferred (bv[24]).
# i26[t] : The 2FA token, attached via Custom op key 26 (bv[24]).
# o5[t]  : Policy signal (bv[24]: 0 = block, 1 = allow).
# ---------------------------------------------------------
always (
  (i1[t]:bv[24] > { #x0003e8 }:bv[24]
   && !(i26[t]:bv[24] = { #x00270f }:bv[24]))
  ? (o5[t]:bv[24] = { #x000000 }:bv[24]) : (o5[t]:bv[24] = { #x000001 }:bv[24])
).`,

    "Adaptive Treasury Vault (Layered Caps)": `# =============================================================
# ADAPTIVE TREASURY VAULT -- Layered Policy in One Clause
# =============================================================
#
# ARCHITECTURE:
#   One clause, evaluated only for the account that submits it, with
#   two layers checked in order. A transfer is allowed only if it
#   passes every layer.
#
#   Layer 1 -- hard safety controls: a time-lock and an absolute cap.
#   Layer 2 -- the per-transfer spending cap, the part you expect to
#              change.
#
# ENGINE ENFORCEMENT:
#   The engine reads o5 after each transfer validation step:
#     o5 = 0       -> block   (user policy rejects transfer)
#     o5 = 1       -> allow   (user policy approves transfer)
#     o5 absent    -> allow   (no user policy triggered)
#
# STREAM TYPES:
#   i1[t]  : transfer amount          (bv[24])
#   i5[t]  : block timestamp          (bv[64])
#   o5[t]  : policy guard signal      (bv[24]: 0=block, 1=allow)
#
# NOTE: i3 (sender) and i4 (recipient) are real bv[384] pubkeys, readable by
# policy rules and enforced at consensus, so recipient clauses (e.g. an i4
# whitelist) are expressible. i2 (balance) is readable by policy rules too.
#
# ----- CHANGING THE CAP -----
# Submitting a new clause from the same account replaces this one as a
# whole. To raise the per-transfer cap to 10000 (#x002710), submit the
# same clause with Layer 2 reading { #x002710 }:bv[24].
#
# Constants: 1750000000 = #x00000000684ee180, 50000 = #x00c350, 5000 = #x001388.
# =============================================================
always (
  # LAYER 1a -- TIME-LOCK: block all transfers before this timestamp.
  (i5[t]:bv[64] < { #x00000000684ee180 }:bv[64])
    ? (o5[t]:bv[24] = { #x000000 }:bv[24])
    : (
      # LAYER 1b -- ABSOLUTE CAP: no single transfer may exceed 50000.
      (i1[t]:bv[24] > { #x00c350 }:bv[24])
        ? (o5[t]:bv[24] = { #x000000 }:bv[24])
        : (
          # LAYER 2 -- PER-TRANSFER SPENDING CAP: 5000.
          (i1[t]:bv[24] > { #x001388 }:bv[24])
            ? (o5[t]:bv[24] = { #x000000 }:bv[24])
            : (o5[t]:bv[24] = { #x000001 }:bv[24])
        )
    )
).`,

    "Programmable Finance Protocol (Aspirational Features)": `# ================================================================
# PROGRAMMABLE FINANCE PROTOCOL — Forward-Looking Tau Contract
# ================================================================
#
# PURPOSE:
#   This contract demonstrates features that the Tau language NEEDS
#   to support for real-world blockchain finance. Each section is
#   annotated with its implementation status:
#
#     [AVAILABLE]    — works in Tau v0.7-alpha today
#     [ASPIRATIONAL] — requires language extensions
#
# This serves as a development roadmap for Tau language features
# needed to make on-chain programmable finance practical.
#
# ================================================================
# STREAM LAYOUT (current ABI):
#   INPUTS:
#     i1[t]  : transfer amount        (bv[24])
#     i2[t]  : sender balance         (bv[24]; parent-block balance, readable by policy clauses, not by fee rules)
#     i3/i4  : from/to pubkeys        (bv[384]; real at admission and apply)
#     i5[t]  : block timestamp        (bv[64])
#     i6..i11: consensus ABI (height, ts, proposer, parent hash, ...)
#     i12[t] : sender real public key (bv[384]; fee rules must be guarded on your own key with it, a policy clause must not mention it)
#     i26+   : your custom inputs (attach via Custom op keys >= 26; i13-i15 and i18-i25 are reserved)
#
#   OUTPUTS (reserved):
#     o1[t]  : transfer validation result (bv[24])
#     o5[t]  : user policy decision        (bv[24]: 0=block, 1=allow)
#     o6[t]  : block validity verdict
#     o7[t]  : proposer eligibility verdict
#     o8[t]  : user CUSTOM fee             (added to total fee)
#     o9[t]  : CONSENSUS fee               (added to total fee)
#     o12+   : free outputs for your own computations
#
#   The aspirational sections below are PSEUDOCODE (not valid Tau today).
#   User rules may reference [t] only, so sections reading earlier steps stay
#   undeployable on this network.
# ================================================================


# ================================================================
# SECTION 1: BASIC TRANSFER CAP
# [AVAILABLE] -- a clause for the submitting account: amount cap
# ================================================================
# This part works today. It is a clause: evaluated only for the
# account that submits it, so it carries no sender guard.

always (
  (i1[t]:bv[24] > { #x00c350 }:bv[24])
    ? (o5[t]:bv[24] = { #x000000 }:bv[24])
    : (o5[t]:bv[24] = { #x000001 }:bv[24])
).


# ================================================================
# SECTION 2: TEMPORAL RATE LIMITING (Sliding Window)
# [ASPIRATIONAL] — requires: o5[t-1] temporal back-references
#                             on OUTPUT streams, and bv addition
#                             across time steps
# ================================================================
# GOAL: Block transfers if total spending in the last N steps
#       exceeds a threshold. This requires:
#   1. Referencing past OUTPUT values (o[t-1], o[t-2], ...)
#   2. Accumulating sums across a time window
#   3. Comparing accumulated totals against a budget
#
# PSEUDOCODE (not valid Tau today):
#
#   # Track cumulative spending in a rolling window
#   # spent_window[t] accumulates the last 10 transfers
#   spent_window[0](amt) := amt
#   spent_window[n](amt) := spent_window[n-1](amt) + i1[t-n]
#
#   always (
#     i3[t] = TREASURY
#     -> ex total (
#       total = spent_window[10](i1[t])
#       && (total > {100000}:bv[16]
#         ? (o5[t] = {0}:bv[16] && o9[t] = {1}:bv[16])
#         : o5[t] = {1}:bv[16])
#     )
#   ).
#
# WHY THIS MATTERS:
#   Rate limiting is the #1 requested DeFi safety feature.
#   Without temporal accumulation, contracts cannot express
#   "no more than X tokens per day" — a basic requirement
#   for treasury management, anti-whale, and compliance.
#
# REQUIRED TAU EXTENSIONS:
#   - Output stream temporal back-references: o5[t-1]
#   - Bitvector addition across time-indexed terms
#   - Recurrence relations over stream values (not just variables)


# ================================================================
# SECTION 3: DYNAMIC FEE CALCULATION
# [ASPIRATIONAL] — requires: bv multiplication, division,
#                             percentage arithmetic
# ================================================================
# GOAL: Compute a fee as a percentage of transfer amount and
#       reject transfers that don't include sufficient fee.
#
# PSEUDOCODE:
#
#   # Fee = 0.5% of amount = amount * 5 / 1000
#   # Requires: bv multiplication and division operators
#   always (
#     i6[t] = {0}:bv[16]    # operation type = transfer
#     -> ex fee (
#       fee = (i1[t] * {5}:bv[16]) / {1000}:bv[16]
#       && (i9[t] < fee      # i9 = fee provided by sender
#         ? (o5[t] = {0}:bv[16] && o9[t] = {4}:bv[16])
#         : o5[t] = {1}:bv[16])
#     )
#   ).
#
# WHY THIS MATTERS:
#   Every blockchain needs fee models. Percentage-based fees,
#   tiered pricing, and dynamic fee markets all require
#   multiplication and division — operations that bitvector
#   theory supports but Tau doesn't expose yet.
#
# REQUIRED TAU EXTENSIONS:
#   - Bitvector multiplication: a * b
#   - Bitvector division: a / b
#   - Bitvector modulo: a % b (useful for remainder checks)


# ================================================================
# SECTION 4: MULTI-PARTY GOVERNANCE (Weighted Voting)
# [ASPIRATIONAL] — requires: persistent state, aggregate
#                             functions, cross-step accumulation
# ================================================================
# GOAL: Allow a set of governance addresses to vote on proposals.
#       A proposal passes when accumulated vote weight exceeds
#       a threshold. The transfer is allowed only if the relevant
#       proposal has passed.
#
# PSEUDOCODE:
#
#   # Governance predicate using recurrence for vote tally
#   # Each step where i6=1 (vote), accumulate weight from i8
#   tally[0](proposal) := {0}:bv[16]
#   tally[n](proposal) := (
#     (i6[t-n] = {1}:bv[16] && i7[t-n] = proposal)
#     ? tally[n-1](proposal) + i8[t-n]
#     : tally[n-1](proposal)
#   )
#
#   # Governance quorum check
#   governance_approved(proposal) :=
#     ex total (
#       total = tally[100](proposal)
#       && total >= {500}:bv[16]   # quorum = 500 weight
#     )
#
#   # Large transfers (>10000) require governance approval
#   always (
#     (i3[t] = TREASURY && i1[t] > {10000}:bv[16])
#     -> (governance_approved({1}:bv[16])
#       ? o5[t] = {1}:bv[16]
#       : (o5[t] = {0}:bv[16] && o9[t] = {2}:bv[16]))
#   ).
#
# WHY THIS MATTERS:
#   DAOs, multisig wallets, and on-chain governance all need
#   the ability to tally votes and enforce quorum. This
#   requires Tau to support:
#   - Recurrence relations that reference input streams at
#     past time steps (i6[t-n], i7[t-n], i8[t-n])
#   - Addition within recurrence bodies
#   - Cross-step state that persists across execution steps
#
# REQUIRED TAU EXTENSIONS:
#   - Stream-indexed recurrence relations: f[n] referencing i[t-n]
#   - Bitvector addition in recurrence bodies
#   - Persistent state semantics (values that survive across steps)


# ================================================================
# SECTION 5: TOKEN VESTING SCHEDULE
# [ASPIRATIONAL] — requires: bv multiplication, temporal
#                             arithmetic (timestamp differences),
#                             min/max functions
# ================================================================
# GOAL: Release tokens linearly over time. A beneficiary can
#       claim tokens proportional to elapsed time since a start
#       date, up to a total grant amount.
#
# PSEUDOCODE:
#
#   # Constants
#   VESTING_START   = {1750000000}:bv[16]
#   VESTING_END     = {1800000000}:bv[16]
#   TOTAL_GRANT     = {100000}:bv[16]
#   BENEFICIARY     = {#x333...333}:bv[384]
#
#   # Linear vesting: released = total * (now - start) / (end - start)
#   # Clamped to [0, TOTAL_GRANT]
#   vested_amount(now) := ex elapsed ex duration ex released (
#     elapsed = max({0}:bv[16], now - VESTING_START)
#     && duration = VESTING_END - VESTING_START
#     && released = min(TOTAL_GRANT, (TOTAL_GRANT * elapsed) / duration)
#     && released   # return value
#   )
#
#   # On vesting claim (i6=2):
#   always (
#     (i6[t] = {2}:bv[16] && i3[t] = BENEFICIARY)
#     -> ex claimable (
#       claimable = vested_amount(i5[t])
#       && o8[t] = claimable
#       && (i1[t] > claimable
#         ? (o5[t] = {0}:bv[16] && o9[t] = {3}:bv[16])
#         : o5[t] = {1}:bv[16])
#     )
#   ).
#
# WHY THIS MATTERS:
#   Token vesting is fundamental to crypto projects — team
#   allocations, investor lockups, community grants. It requires:
#   - Timestamp subtraction and comparison
#   - Multiplication and division for proportional calculation
#   - min/max clamping functions
#   - Output streams that emit computed values (o8 = claimable)
#
# REQUIRED TAU EXTENSIONS:
#   - min(a, b), max(a, b) as built-in or definable functions
#   - Bitvector multiplication / division
#   - Subtraction that handles underflow gracefully


# ================================================================
# SECTION 6: CROSS-STREAM COMPUTED DEPENDENCY
# [ASPIRATIONAL] — requires: multiple output streams computed
#                             from shared intermediate values
# ================================================================
# GOAL: Compute an intermediate decision once and use it to
#       drive multiple output streams (policy + audit log).
#
# PSEUDOCODE:
#
#   always (
#     i3[t] = TREASURY
#     -> ex decision ex reason (
#       # Compute decision once
#       (i1[t] > {50000}:bv[16]
#         ? (decision = {0}:bv[16] && reason = {1}:bv[16])    # blocked: rate limit
#         : (i1[t] > {10000}:bv[16] && !governance_approved()
#           ? (decision = {0}:bv[16] && reason = {2}:bv[16])  # blocked: no governance
#           : (decision = {1}:bv[16] && reason = {0}:bv[16])  # allowed
#         ))
#       # Fan out to multiple outputs
#       && o5[t] = decision
#       && o9[t] = reason
#     )
#   ).
#
# WHY THIS MATTERS:
#   Real contracts need audit trails. The ability to compute
#   a decision and simultaneously write it to a policy stream
#   AND a reason-code stream enables on-chain compliance logging.
#   Current Tau can write to multiple outputs, but computing
#   intermediate values via 'ex' and fanning them out to several
#   streams is untested at scale and may need optimization.
#
# WHAT'S NEEDED:
#   - Verification that 'ex' variables can drive multiple output
#     stream assignments within the same always(...) clause
#   - Performance optimization for multi-output resolution
#   - Engine support for reading o9 as an audit/receipt stream


# ================================================================
# SECTION 7: POINTWISE REVISION FOR GOVERNANCE UPGRADES
# [AVAILABLE] — pointwise revision works today
# ================================================================
# The governance section above can be upgraded via pointwise
# revision. For example, to change the quorum from 500 to 750:
#
#   always (
#     (i3[t] = {#x111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111}:bv[384]
#       && i1[t] > {10000}:bv[16])
#     -> (governance_approved_v2({1}:bv[16])
#       ? o5[t] = {1}:bv[16]
#       : (o5[t] = {0}:bv[16] && o9[t] = {2}:bv[16]))
#   ).
#
# Where governance_approved_v2 uses a threshold of 750 instead
# of 500. The registered clause is replaced and the new one takes effect.


# ================================================================
# SUMMARY: REQUIRED TAU LANGUAGE EXTENSIONS
# ================================================================
#
# Priority 1 (Unlocks basic DeFi):
#   - Bitvector multiplication:  a * b
#   - Bitvector division:        a / b
#   - Output temporal references: o5[t-1] in specifications
#
# Priority 2 (Unlocks governance & compliance):
#   - Stream-indexed recurrence: f[n] referencing i[t-n]
#   - Aggregate temporal functions: sum over window
#   - Cross-step persistent state semantics
#
# Priority 3 (Unlocks advanced finance):
#   - min/max built-in functions
#   - Modulo operator: a % b
#   - Multiple output stream fan-out optimization
#   - Engine support for audit/receipt streams (o9)
#
# ================================================================`
};

// Kept apart from ruleTemplates: a guard sent as a normal rule would become the
// account's transfer policy. Guards read i1 (change kind), i5 and slots i18..i25 only.
const guardTemplates = {
    "Guard: Any policy change needs co-signer X": `# ---------------------------------------------------------
# ANY POLICY CHANGE NEEDS A CO-SIGNER
# ---------------------------------------------------------
# Every change to your o5 policy -- set, revoke, accept an offer, and
# any change to this guard -- is blocked until co-signer X has voted
# to approve the request. A stolen key alone cannot change your policy.
#
# i18[t] : approval slot, bv[384]. The node writes X's public key here
#          once X's signed approval vote is verified; otherwise 0.
# o5[t]  : verdict (bv[24]: 0 = block the change, 1 = allow it)
# ---------------------------------------------------------
# Replace the key with X's 96-character public key hex, then request
# this guard with X declared as approver for slot 18.
always ((i18[t]:bv[384] = { #xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa }:bv[384]) ? (o5[t]:bv[24] = { #x000001 }:bv[24]) : (o5[t]:bv[24] = { #x000000 }:bv[24])).`,

    "Guard: 2 of 3 co-signers for any policy change": `# ---------------------------------------------------------
# 2 OF 3 CO-SIGNERS FOR ANY POLICY CHANGE
# ---------------------------------------------------------
# Every change to your o5 policy -- set, revoke, accept an offer, and
# any change to this guard -- is blocked until at least two of your
# three co-signers have voted to approve the request.
#
# i18/i19/i20 : approval slots, bv[384]. The node writes an approver's
#               public key into their slot once their signed approval
#               vote is verified; an unfilled slot reads 0.
# o5[t]       : verdict (bv[24]: 0 = block the change, 1 = allow it)
# ---------------------------------------------------------
# Replace each key with a co-signer's 96-character public key hex, then
# request this guard with the three approvers declared for slots 18-20.
always (( ((i18[t]:bv[384] = { #xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa }:bv[384]) && (i19[t]:bv[384] = { #xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb }:bv[384]))
 || ((i18[t]:bv[384] = { #xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa }:bv[384]) && (i20[t]:bv[384] = { #xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc }:bv[384]))
 || ((i19[t]:bv[384] = { #xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb }:bv[384]) && (i20[t]:bv[384] = { #xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc }:bv[384])) ) ? (o5[t]:bv[24] = { #x000001 }:bv[24]) : (o5[t]:bv[24] = { #x000000 }:bv[24])).`,

    "Guard: Revoking needs a co-signer (weaker)": `# ---------------------------------------------------------
# REVOKING NEEDS A CO-SIGNER, SETTING A NEW POLICY DOES NOT
# ---------------------------------------------------------
# WEAKER THAN THE OTHER GUARDS. Only setting a policy (kind 1),
# accepting an offer (kind 3) and replacing the R1 guard (kind 4) are
# allowed without anyone; every other change is blocked until
# co-signer X approves. A thief holding your key can therefore replace
# your policy, or this guard itself, with a permissive one and then
# drain the account. Installed at R2 or above it protects nothing:
# replacing R1 needs no one, and R1 judges your policy. Use it only to
# stop accidental or lone revocations.
#
# What it judges depends on the level it is installed at. At R1 it
# judges changes to your o5 policy, its own replacement or revocation,
# and the creation of R2. At R2 and above it judges replacement of the
# level below, its own replacement or revocation, and the creation of
# the next level.
#
# i1[t]  : kind of change: 1 set o5, 2 revoke o5, 3 accept, 4/5 set/
#          revoke R1, 6/7 R2, and so on up to 18/19 R8 (bv[24])
# i18[t] : approval slot, bv[384]; holds X's public key once X's
#          signed approval vote is verified, otherwise 0
# o5[t]  : verdict (bv[24]: 0 = block the change, 1 = allow it)
# ---------------------------------------------------------
# Replace the key with X's 96-character public key hex.
always (((!(i1[t]:bv[24] = { #x000001 }:bv[24]) && !(i1[t]:bv[24] = { #x000003 }:bv[24]) && !(i1[t]:bv[24] = { #x000004 }:bv[24]))
 && !(i18[t]:bv[384] = { #xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa }:bv[384])) ? (o5[t]:bv[24] = { #x000000 }:bv[24]) : (o5[t]:bv[24] = { #x000001 }:bv[24])).`,

    "Guard: one approver per policy part, plus an account-wide one": `# ---------------------------------------------------------
# ONE APPROVER PER POLICY PART, PLUS AN ACCOUNT-WIDE ONE
# ---------------------------------------------------------
# Every change needs co-signer Z. A change of policy part 1 also needs
# co-signer X, and a change of part 2 also needs co-signer Y. Parts 3
# to 8, and every change of this guard itself, need Z alone.
#
# In a guard, i2 is the policy part a change targets, or whose chain it
# changes (0 for this guard itself). In a policy, i2 is the balance:
# never copy a body between a guard and a policy.
#
# i2[t]  : the policy part the change targets, bv[24]
# i18[t] : approval slot, bv[384]; holds X's public key once X's signed
#          approval vote is verified, otherwise 0. i19 is Y's, i20 is Z's.
# o5[t]  : verdict (bv[24]: 0 = block the change, 1 = allow it)
# ---------------------------------------------------------
# Replace each key with a co-signer's 96-character public key hex, then
# request this guard with X, Y and Z declared for slots 18, 19 and 20.
always ( ( (i2[t]:bv[24] = { #x000001 }:bv[24] && !(i18[t]:bv[384] = { #xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa }:bv[384]))
        || (i2[t]:bv[24] = { #x000002 }:bv[24] && !(i19[t]:bv[384] = { #xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb }:bv[384]))
        || !(i20[t]:bv[384] = { #xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc }:bv[384]) )
    ? (o5[t]:bv[24] = { #x000000 }:bv[24])
    : (o5[t]:bv[24] = { #x000001 }:bv[24]) ).`,

    "Guard: account-wide co-signer on slot 22": `# ---------------------------------------------------------
# AN ACCOUNT-WIDE CO-SIGNER
# ---------------------------------------------------------
# Use it as the account-wide guard when policy parts have guards of
# their own. Every change to a policy part then needs this co-signer
# too, and so does any change to this guard.
#
# Slot convention: the guard of a policy part uses i18 to i21, the
# account-wide guard uses i22 to i25. One account that approves for
# both must sit in the same slot in both, because a request names each
# approver only once.
#
# i22[t] : approval slot, bv[384]; holds the co-signer's public key once
#          their signed approval vote is verified, otherwise 0
# o5[t]  : verdict (bv[24]: 0 = block the change, 1 = allow it)
# ---------------------------------------------------------
# Replace the key with the co-signer's 96-character public key hex, then
# request this guard with them declared as approver for slot 22.
always ((i22[t]:bv[384] = { #xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa }:bv[384]) ? (o5[t]:bv[24] = { #x000001 }:bv[24]) : (o5[t]:bv[24] = { #x000000 }:bv[24])).`
};

function initRuleTemplates() {
    const menu = document.getElementById('rule-templates-menu');
    if (!menu) return;

    for (const [name, ruleText] of Object.entries(ruleTemplates)) {
        const li = document.createElement('li');
        const a = document.createElement('a');
        a.className = 'dropdown-item';
        a.href = '#';
        a.textContent = name;
        a.addEventListener('click', (e) => {
            e.preventDefault();
            if (ruleEditor) {
                ruleEditor.setValue(ruleText);
            } else if (txRule) {
                txRule.value = ruleText;
                onRuleEdited();
            }
            log(`Loaded template: ${name}`);
        });
        li.appendChild(a);
        menu.appendChild(li);
    }
}

// --- Policy change requests ---

const RULE_CHANGE_KINDS = {
    1: 'Set policy',
    2: 'Revoke policy',
    3: 'Accept offer',
    4: 'Set guard',
    5: 'Revoke guard',
    6: 'Set guard R2',
    7: 'Revoke guard R2',
    8: 'Set guard R3',
    9: 'Revoke guard R3',
    10: 'Set guard R4',
    11: 'Revoke guard R4',
    12: 'Set guard R5',
    13: 'Revoke guard R5',
    14: 'Set guard R6',
    15: 'Revoke guard R6',
    16: 'Set guard R7',
    17: 'Revoke guard R7',
    18: 'Set guard R8',
    19: 'Revoke guard R8'
};
const MAX_AUTHORITY_LEVELS = 8;
const MAX_POLICY_PARTS = 8;

// Kinds 4..19: set R(L) = 2L+2, revoke R(L) = 2L+3.
function authorityKindFor(op, level) {
    return 2 + 2 * level + (op === 'revoke' ? 1 : 0);
}

function authorityKindTarget(kind) {
    if (kind < 4) return null;
    return { level: Math.floor((kind - 2) / 2), op: kind % 2 === 0 ? 'set' : 'revoke' };
}

// Time escape follows the level a change targets, never the judge.
function ruleChangeEscapeEligible(kind) {
    const target = authorityKindTarget(kind);
    return target === null || target.level <= 1;
}
const RULE_CHANGE_DELAY_BLOCKS = 1000;
const MAX_APPROVAL_WINDOW_BLOCKS = 10000;
const DEFAULT_RULE_CHANGE_EXPIRE_IN = 2 * RULE_CHANGE_DELAY_BLOCKS;
const APPROVAL_SLOTS = [18, 19, 20, 21, 22, 23, 24, 25];

function parseApproverLines(text) {
    const out = {};
    for (const raw of String(text || '').split('\n')) {
        const line = raw.trim();
        if (!line) continue;
        const m = /^(\d+)\s*=\s*([0-9a-fA-F]{96})$/.exec(line);
        if (!m) throw new Error(`Approver line must look like 18=<96-hex public key>: ${line}`);
        const slot = parseInt(m[1], 10);
        if (!APPROVAL_SLOTS.includes(slot)) throw new Error(`Slot ${slot} is not an approval slot (18-25).`);
        if (String(slot) in out) throw new Error(`Slot ${slot} is given twice.`);
        out[String(slot)] = m[2].toLowerCase();
    }
    const keys = Object.values(out);
    if (new Set(keys).size !== keys.length) throw new Error("Approvers must be distinct accounts.");
    return out;
}

// Every consensus-defaulted field is sent explicitly so the signed bytes are the ones the node rebuilds.
function buildRuleChangeRequestBody(draft) {
    const kind = Number(draft.kind);
    if (!Number.isInteger(kind) || !(kind in RULE_CHANGE_KINDS)) throw new Error("kind must be 1 to 19.");
    const part = draft.part === undefined ? 1 : Number(draft.part);
    if (!Number.isInteger(part) || part < 1 || part > MAX_POLICY_PARTS) throw new Error("part must be 1 to 8.");
    const chain = draft.chain === undefined ? 0 : Number(draft.chain);
    if (!Number.isInteger(chain) || chain < 0 || chain > MAX_POLICY_PARTS) throw new Error("chain must be 0 to 8.");
    const namesPart = kind <= 3;
    if (!namesPart && part !== 1) throw new Error("This kind carries no part.");
    if (namesPart && chain !== 0) throw new Error("This kind carries no chain.");
    const hasBody = kind === 1 || kind === 3 || (kind >= 4 && kind % 2 === 0);
    const ruleText = draft.rule_text || '';
    const offerId = (draft.offer_id || '').trim().toLowerCase();
    if (hasBody && !ruleText.trim()) throw new Error("This kind needs a rule text.");
    if (!hasBody && ruleText) throw new Error("This kind carries no rule text.");
    if (kind === 3) {
        if (!/^[0-9a-f]{64}$/.test(offerId)) throw new Error("offer_id must be 64 hex digits.");
    } else if (offerId) {
        throw new Error("Only an accept carries an offer id.");
    }
    const escape = draft.escape_blocks;
    if (escape !== undefined) {
        if (!hasBody) throw new Error("This kind carries no escape_blocks.");
        if (escape !== 'never' && !(Number.isInteger(escape) && escape >= 1 && escape <= 9000)) {
            throw new Error('escape_blocks must be 1 to 9000 or "never".');
        }
    }
    return {
        ...(escape === undefined ? {} : { escape_blocks: escape }),
        tx_type: 'rule_change_request',
        kind: kind,
        ...(namesPart ? { part: part } : { chain: chain }),
        rule_text: ruleText,
        offer_id: offerId,
        approvers: draft.approvers || {}
    };
}

function buildRuleChangeCancelBody(requestId) {
    const id = String(requestId || '').trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(id)) throw new Error("request_id must be 64 hex digits.");
    return { tx_type: 'rule_change_cancel', request_id: id };
}

function signPolicyTx(txBody, senderPub, seq, expireAtHeight, feeLimit) {
    if (senderPub !== bytesToHex(currentKeyPair.pub)) throw new Error("sender_pubkey does not match connected wallet");
    const signingDict = {
        sender_pubkey: senderPub,
        sequence_number: seq,
        expiration_time: Math.floor(Date.now() / 1000) + 600,
        expire_at_height: expireAtHeight,
        fee_limit: String(feeLimit),
        ...txBody
    };
    const msgHash = sha256(new TextEncoder().encode(canonicalize(signingDict)));
    return { ...signingDict, signature: bytesToHex(bls.sign(msgHash, currentKeyPair.priv)) };
}

function liveTauLines(text) {
    return String(text).split('\n').filter((l) => !l.trim().startsWith('#')).join('\n');
}

function policyTemplatesForKind(kind) {
    if (kind >= 4 && authorityKindTarget(kind).op === 'set') return guardTemplates;
    if (kind !== 1) return {};
    const out = {};
    for (const [name, text] of Object.entries(ruleTemplates)) {
        if (/\bo5\s*\[/.test(liveTauLines(text))) out[name] = text;
    }
    return out;
}

function parseEscapeField(text) {
    const value = String(text || '').trim();
    if (!value) return undefined;
    if (value === 'never') return value;
    if (/^[0-9]+$/.test(value) && Number(value) >= 1 && Number(value) <= 9000) return Number(value);
    throw new Error('Escape delay must be empty, 1 to 9000, or "never".');
}

// The node's advisory reply about a draft, or null when it cannot be had.
function policyAskNode(draft) {
    return new Promise((resolve) => {
        const finish = (data) => {
            window.removeEventListener('approvalPreviewResponse', onResp);
            clearTimeout(timer);
            resolve(data);
        };
        const onResp = (e) => finish(e.detail.status === 'ok' && 'escape_delay_blocks' in e.detail.data
            ? e.detail.data : null);
        const timer = setTimeout(() => finish(null), 5000);
        window.addEventListener('approvalPreviewResponse', onResp);
        sendRpc("getapprovalpreview " + JSON.stringify({ ...draft, request_type: 'rule_change', probe: false }));
    });
}

function ruleChangeChainName(chain) {
    return chain ? `part ${chain}` : 'account-wide';
}

function ruleChangeDelayText(delay) {
    return delay === null || delay === undefined || delay === 'never' ? 'never' : `${delay} blocks`;
}

function ruleChangeRequestedDelay(kind, asked) {
    const target = authorityKindTarget(kind);
    if (kind === 2 || (target && target.op === 'revoke')) return "removes this rule's delay";
    return asked === null || asked === undefined ? 'keeps the present delay' : ruleChangeDelayText(asked);
}

function ruleChangeJudgeText(status, judges) {
    const names = (judges || []).map((j) => j.name).join(' and ');
    if (status === 'invalid') return "invalid for the account's current rules";
    if (status === 'wait') return 'no rule judges it, it releases after the delay';
    if (status === 'none') return 'no judge';
    return status === 'judge' && names ? `judged by ${names}` : '';
}

function policyFetchOfferText(offerId) {
    return new Promise((resolve, reject) => {
        const onResp = (e) => {
            window.removeEventListener('ruleOfferResponse', onResp);
            clearTimeout(timer);
            if (e.detail.status === 'ok' && e.detail.rule_text) resolve(e.detail.rule_text);
            else reject(new Error(e.detail.error || "The node no longer has this offer's text."));
        };
        const timer = setTimeout(() => {
            window.removeEventListener('ruleOfferResponse', onResp);
            reject(new Error("Timed out fetching the offer."));
        }, 5000);
        window.addEventListener('ruleOfferResponse', onResp);
        sendRpc("getruleoffer " + offerId);
    });
}

function formatRuleChangeSummary(body, expireIn, expireAtHeight, answer) {
    let text = `Transaction Type: rule_change_request\n`
        + `Kind: ${RULE_CHANGE_KINDS[body.kind]} (${body.kind})\n`;
    if (body.kind <= 3) text += `Part: ${body.part}\n`;
    else text += `Chain: ${ruleChangeChainName(body.chain)}\n`;
    if (body.offer_id) text += `Offer: ${body.offer_id}\n`;
    if (body.rule_text) {
        text += body.rule_text.length <= 500
            ? `Body:\n${body.rule_text}\n`
            : `Body: ${body.rule_text.length} characters\n`;
    }
    const slots = Object.entries(body.approvers);
    const delay = answer ? answer.escape_delay_blocks
        : ruleChangeEscapeEligible(body.kind) ? RULE_CHANGE_DELAY_BLOCKS : null;
    const eligible = delay !== null;
    text += slots.length
        ? `Approvers:\n${slots.map(([s, k]) => `  i${s}: ${k}`).join('\n')}\n`
        : eligible
            ? `Approvers: none (the request releases at the time escape)\n`
            : `Approvers: none (only the judge's approvals can release this request)\n`;
    if (answer) text += `Approval: ${ruleChangeJudgeText(answer.judge_status, answer.judges)}\n`;
    else text += `The node could not be asked; the delay shown is the default and no warnings were checked.\n`;
    if (answer && answer.screen && !answer.screen.ok) {
        const reason = answer.screen.error ? `: ${answer.screen.error}` : '';
        text += `WARNING: the node will refuse this request${reason}\n`;
    }
    text += `Requested delay: ${ruleChangeRequestedDelay(body.kind, body.escape_blocks)}\n`;
    text += `Expires at height ${expireAtHeight} (${expireIn} blocks from the next block)\n`;
    if (eligible) {
        text += `Time escape: ${delay} blocks after it is mined\n`;
        if (expireIn <= delay) {
            text += `WARNING: this expires before the time escape, so it can only release through approvals.\n`;
        }
    } else {
        text += `No time escape: this change releases only through the judge's approvals.\n`;
    }
    for (const warning of (answer && answer.warnings) || []) text += `WARNING: ${warning}\n`;
    if (slots.length) {
        text += `Decline: once every approver answered, one decline ends the request when the judging rule still blocks.\n`;
    }
    return text;
}

async function onSendPolicyRequest() {
    if (!isConnected || !currentKeyPair) {
        log("Not connected or no wallet generated.", "error");
        return;
    }
    if (!Number.isInteger(tipHeight)) {
        log("Chain height unknown -- refresh the account before sending.", "error");
        return;
    }
    try {
        const kind = Number(document.getElementById('pc-kind').value);
        let ruleText = document.getElementById('pc-body').value;
        const offerId = document.getElementById('pc-offer-id').value;
        const part = kind <= 3 ? Number(document.getElementById('pc-part').value) : 1;
        const chain = kind >= 4 ? Number(document.getElementById('pc-chain').value) : 0;
        const approvers = parseApproverLines(document.getElementById('pc-approvers').value);
        const expireIn = parseInt(document.getElementById('pc-expire-in').value, 10);
        const fee = Number(policyFee.value === '' ? '10' : policyFee.value);
        if (!Number.isInteger(expireIn) || expireIn < 1) throw new Error("Expire-in must be at least 1 block.");
        if (expireIn > MAX_APPROVAL_WINDOW_BLOCKS) throw new Error(`Expire-in may be at most ${MAX_APPROVAL_WINDOW_BLOCKS} blocks.`);
        if (!Number.isInteger(fee) || fee < 0) throw new Error("Fee limit must be a non-negative integer.");

        if (kind === 3) ruleText = await policyFetchOfferText(offerId.trim().toLowerCase());
        const hasBody = kind === 1 || kind === 3 || (kind >= 4 && kind % 2 === 0);
        const escape = hasBody ? parseEscapeField(document.getElementById('pc-escape').value) : undefined;
        const body = buildRuleChangeRequestBody({ kind, part, chain, escape_blocks: escape, rule_text: hasBody ? ruleText : '', offer_id: offerId, approvers });
        const expireAtHeight = tipHeight + 1 + expireIn;

        const answer = await policyAskNode({ ...body, sender_pubkey: bytesToHex(currentKeyPair.pub) });
        const ok = await customConfirm("Please review the transaction details:\n\n"
            + formatRuleChangeSummary(body, expireIn, expireAtHeight, answer) + "\nSign and submit?");
        if (!ok) return;

        let seq = pendingSequence !== null ? pendingSequence : parseInt(statSequence.textContent);
        if (isNaN(seq)) seq = 0;
        const signed = signPolicyTx(body, bytesToHex(currentKeyPair.pub), seq, expireAtHeight, fee);
        _pendingPolicyTx = { seq };
        sendRpc("sendtx " + JSON.stringify(signed));
        log("Sending policy change request...", "warn");
    } catch (e) {
        _pendingPolicyTx = null;
        log(`[POLICY REQUEST] ${e.message}`, "error");
    }
}

async function onSendPolicyCancel(requestId) {
    if (!isConnected || !currentKeyPair) {
        log("Not connected or no wallet generated.", "error");
        return;
    }
    try {
        if (!Number.isInteger(tipHeight)) throw new Error("Chain height unknown -- refresh the account first.");
        const body = buildRuleChangeCancelBody(requestId);
        const ok = await customConfirm(`Cancel rule-change request ${body.request_id}?\n\nThis is feeless. Sign and submit?`);
        if (!ok) return;
        let seq = pendingSequence !== null ? pendingSequence : parseInt(statSequence.textContent);
        if (isNaN(seq)) seq = 0;
        const signed = signPolicyTx(body, bytesToHex(currentKeyPair.pub), seq, tipHeight + 1 + DEFAULT_EXPIRY_BLOCKS, 0);
        _pendingPolicyTx = { seq };
        sendRpc("sendtx " + JSON.stringify(signed));
        log("Sending cancel...", "warn");
    } catch (e) {
        _pendingPolicyTx = null;
        log(`[POLICY CANCEL] ${e.message}`, "error");
    }
}

function ruleChangeRowText(row) {
    const states = Object.entries(row.approvers || {}).map(([s, a]) => `i${s} ${a.state}`).join(', ');
    const chain = row.chain === null || row.chain === undefined
        ? '' : `chain ${ruleChangeChainName(row.chain)}, `;
    const judge = ruleChangeJudgeText(row.judge_status, row.judges);
    const escape = row.escape_height === null || row.escape_height === undefined
        ? 'no time escape' : `escape at ${row.escape_height}`;
    const inForce = row.status === 'open'
        ? `, delay in force: ${ruleChangeDelayText(row.escape_delay_blocks)}` : '';
    return `${chain}targets R${row.target_level}${judge ? `, ${judge}` : ''}`
        + `, requested delay: ${ruleChangeRequestedDelay(row.kind, row.escape_blocks)}${inForce}`
        + `, ${escape}, expires at ${row.expire_at_height}`
        + (states ? `; ${states}` : '; no approvers');
}

function renderPolicyRequests(data) {
    const list = document.getElementById('pc-requests');
    if (!list) return;
    list.textContent = '';
    const rows = (data.outgoing || []).filter((r) => r.request_type === 'rule_change');
    if (data.more) {
        const cut = document.createElement('div');
        cut.className = 'small';
        cut.textContent = `Only the oldest ${POLICY_REQUEST_MAX_PAGES} pages of requests are shown. Use the CLI for the rest.`;
        list.appendChild(cut);
    }
    if (!rows.length) {
        if (!data.more) list.textContent = 'No rule-change requests from this account.';
        return;
    }
    for (const row of rows) {
        const item = document.createElement('div');
        item.className = 'pc-request';
        const head = document.createElement('div');
        head.textContent = `${row.kind_name}${row.part === null || row.part === undefined ? '' : ` (part ${row.part})`} -- ${row.status}${row.ready ? ' (ready)' : ''}`;
        const id = document.createElement('div');
        id.className = 'font-monospace small';
        id.textContent = row.request_id;
        const meta = document.createElement('div');
        meta.className = 'small';
        meta.textContent = ruleChangeRowText(row);
        item.append(head, id, meta);
        if (row.failure_reason) {
            const why = document.createElement('div');
            why.className = 'small';
            why.textContent = `Why it failed: ${row.failure_reason}`;
            item.appendChild(why);
        }
        if (row.end_reason) {
            const ended = document.createElement('div');
            ended.className = 'small';
            ended.textContent = `Why it ended: ${row.end_reason}`;
            item.appendChild(ended);
        }
        if (row.status === 'open') {
            const btn = document.createElement('button');
            btn.className = 'btn-sm danger-btn';
            btn.textContent = 'Cancel';
            btn.addEventListener('click', () => onSendPolicyCancel(row.request_id));
            item.appendChild(btn);
        }
        list.appendChild(item);
    }
}

function refreshPolicyRequests() {
    if (!currentKeyPair) {
        log("No wallet loaded.", "error");
        return;
    }
    // A new walk replaces the old one.
    // The answers of the old walk match no page of it.
    const address = bytesToHex(currentKeyPair.pub);
    const walk = { address, rows: [], pages: 0, retries: 0, command: null, waiting: null };
    _policyWalk = walk;
    sendPolicyPage(walk, `getapprovalrequests ${address} out`);
}

function sendPolicyPage(walk, command) {
    walk.command = command;
    Promise.resolve(sendRpc(command)).then((index) => {
        if (_policyWalk !== walk) return;
        if (Number.isInteger(index)) walk.waiting = index;
        else _policyWalk = null;
    });
}

// The list is oldest first, so the open requests come on the last pages.
// Only the own requests fill this list, and each costs the account a fee.
function onPolicyRequestsAnswer(command, ok, data, errMsg) {
    const walk = _policyWalk;
    walk.waiting = null;
    if (command === 'rate_limit' && walk.retries < POLICY_REQUEST_MAX_RETRIES) {
        walk.retries += 1;
        setTimeout(() => {
            if (_policyWalk === walk) sendPolicyPage(walk, walk.command);
        }, POLICY_REQUEST_RETRY_DELAY_MS);
        return;
    }
    if (!ok || command !== 'getapprovalrequests') {
        _policyWalk = null;
        log(`getapprovalrequests: ${ok ? `the node answered ${command}` : errMsg}`, 'error');
        return;
    }
    walk.retries = 0;
    walk.rows.push(...(data.outgoing || []).filter((r) => r.request_type === 'rule_change'));
    walk.pages += 1;
    const more = Boolean(data.more && data.next);
    if (more && walk.pages < POLICY_REQUEST_MAX_PAGES) {
        setTimeout(() => {
            if (_policyWalk === walk) sendPolicyPage(walk, `getapprovalrequests ${walk.address} out after=${data.next}`);
        }, POLICY_REQUEST_PAGE_DELAY_MS);
        return;
    }
    _policyWalk = null;
    renderPolicyRequests({ outgoing: walk.rows, more });
}

function updatePolicyKindFields() {
    const kind = Number(document.getElementById('pc-kind').value);
    document.getElementById('pc-body-group').style.display = kind === 1 || (kind >= 4 && kind % 2 === 0) ? '' : 'none';
    const target = authorityKindTarget(kind);
    document.getElementById('pc-level-group').style.display = target ? '' : 'none';
    document.getElementById('pc-part-group').style.display = kind <= 3 ? '' : 'none';
    document.getElementById('pc-chain-group').style.display = target ? '' : 'none';
    document.getElementById('pc-escape-group').style.display =
        kind === 1 || kind === 3 || (target && target.op === 'set') ? '' : 'none';
    if (target) document.getElementById('pc-level').value = String(target.level);
    document.getElementById('pc-offer-group').style.display = kind === 3 ? '' : 'none';
    const select = document.getElementById('pc-template');
    select.textContent = '';
    const blank = document.createElement('option');
    blank.value = '';
    blank.textContent = 'Load template...';
    select.appendChild(blank);
    for (const name of Object.keys(policyTemplatesForKind(kind))) {
        const opt = document.createElement('option');
        opt.value = name;
        opt.textContent = name;
        select.appendChild(opt);
    }
}

function initPolicyPanel() {
    const kindSelect = document.getElementById('pc-kind');
    if (!kindSelect) return;
    for (const [k, label] of Object.entries(RULE_CHANGE_KINDS)) {
        const opt = document.createElement('option');
        opt.value = k;
        opt.textContent = `${label} (${k})`;
        kindSelect.appendChild(opt);
    }
    const partSelect = document.getElementById('pc-part');
    for (let part = 1; part <= MAX_POLICY_PARTS; part++) {
        const opt = document.createElement('option');
        opt.value = String(part);
        opt.textContent = String(part);
        partSelect.appendChild(opt);
    }
    const chainSelect = document.getElementById('pc-chain');
    for (let chain = 0; chain <= MAX_POLICY_PARTS; chain++) {
        const opt = document.createElement('option');
        opt.value = String(chain);
        opt.textContent = chain ? `Part ${chain}` : 'Account-wide';
        chainSelect.appendChild(opt);
    }
    const levelSelect = document.getElementById('pc-level');
    for (let level = 1; level <= MAX_AUTHORITY_LEVELS; level++) {
        const opt = document.createElement('option');
        opt.value = String(level);
        opt.textContent = `R${level}`;
        levelSelect.appendChild(opt);
    }
    levelSelect.addEventListener('change', () => {
        const target = authorityKindTarget(Number(kindSelect.value));
        if (!target) return;
        kindSelect.value = String(authorityKindFor(target.op, Number(levelSelect.value)));
        updatePolicyKindFields();
    });
    document.getElementById('pc-expire-in').value = String(DEFAULT_RULE_CHANGE_EXPIRE_IN);
    kindSelect.addEventListener('change', updatePolicyKindFields);
    document.getElementById('pc-template').addEventListener('change', (e) => {
        const kind = Number(kindSelect.value);
        const text = policyTemplatesForKind(kind)[e.target.value];
        if (text) document.getElementById('pc-body').value = text;
    });
    document.getElementById('btn-pc-send').addEventListener('click', onSendPolicyRequest);
    document.getElementById('btn-pc-refresh').addEventListener('click', refreshPolicyRequests);
    document.getElementById('btn-pc-cancel').addEventListener('click', () => {
        onSendPolicyCancel(document.getElementById('pc-cancel-id').value);
    });
    updatePolicyKindFields();
}

// --- Governance Rule Templates ---
const govRuleTemplates = {
    "Default V1 Consensus Policy": `# Tau-Driven Consensus v1 Interface
#
# i6: Block height
# i7: Block timestamp
# i8: Proposer identity (yid)
# i9: Previous block hash (yid)
# i10: Host proof validity (1 for valid, 0 for invalid)
# i11: Claims summary (yid)
#
# o6: Block validity
# o7: Proposer eligibility

always (
    o6[t]:bv[16] = i10[t]:bv[16] &&
    o7[t]:bv[16] = { 1 }:bv[16]
).`,

    //     "Halt Network (Reject all blocks)": `# ---------------------------------------------------------
    // # HALT NETWORK EMERGENCY RULE
    // # ---------------------------------------------------------
    // # This consensus rule rejects all block proposals unconditionally.
    // # Useful for freezing the network during critical migrations.
    // always (
    //     o6[t]:bv[16] = { 0 }:bv[16] &&
    //     o7[t]:bv[16] = { 0 }:bv[16]
    // ).`,

    "Whitelist Specific Proposer": `# ---------------------------------------------------------
# WHITELIST PROPOSER
# ---------------------------------------------------------
# Restricts proposer eligibility (o7) to a specific identity (yid).
# Replace #x111...111 with the allowed miner's public key point.
always (
    o6[t]:bv[16] = i10[t]:bv[16] &&
    ((i8[t]:bv[384] = { #x111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111 }:bv[384]) ? 
        o7[t]:bv[16] = { 1 }:bv[16] : 
        o7[t]:bv[16] = { 0 }:bv[16]
    )
).`
};

function initGovRuleTemplates() {
    const govMenu = document.getElementById('gov-rule-templates-menu');
    if (!govMenu) return;

    for (const [name, ruleText] of Object.entries(govRuleTemplates)) {
        const li = document.createElement('li');
        const a = document.createElement('a');
        a.className = 'dropdown-item';
        a.href = '#';
        a.textContent = name;
        a.addEventListener('click', (e) => {
            e.preventDefault();
            if (revisionEditors.length > 0) {
                revisionEditors[0].setValue(ruleText);
                log(`Loaded governance template: ${name} into Revision [0]`);
            } else {
                addRevisionEditor(ruleText);
                log(`Loaded governance template: ${name} (added new revision)`);
            }
        });
        li.appendChild(a);
        govMenu.appendChild(li);
    }
}

// ==========================================
// --- Governance Logic ---
// ==========================================

function getGovPanel() {
    return document.getElementById('gov-panel');
}

function debounce(func, wait) {
    let timeout;
    return function (...args) {
        clearTimeout(timeout);
        timeout = setTimeout(() => func.apply(this, args), wait);
    };
}

function initGovernance() {
    if (!getGovPanel()) return;

    // 1. Initial editor
    addRevisionEditor();

    // 2. Event listeners
    if (btnAddRevision) btnAddRevision.addEventListener('click', addRevisionEditor);

    if (govPatchEnable) {
        govPatchEnable.addEventListener('change', () => {
            govPatchFields.style.display = govPatchEnable.checked ? 'block' : 'none';
            govPatchAdvanced.style.display = govPatchEnable.checked ? 'block' : 'none';
            triggerPreviewUpdate();
        });
    }

    if (govActivateHeight) govActivateHeight.addEventListener('input', debounce(triggerPreviewUpdate, 500));
    if (govPatchRaw) govPatchRaw.addEventListener('input', debounce(triggerPreviewUpdate, 500));

    if (btnCopyPreviewId) {
        btnCopyPreviewId.addEventListener('click', () => {
            if (govPreviewId.value && latestPreview.updateId) {
                navigator.clipboard.writeText(govPreviewId.value).then(() => {
                    log("Copied Update ID to clipboard.", "success");
                });
            }
        });
    }

    if (btnUsePreviewId) btnUsePreviewId.addEventListener('click', usePreviewIdInVote);
    if (btnPasteDraftId) btnPasteDraftId.addEventListener('click', usePreviewIdInVote);

    if (govVoteUpdateId) {
        const validateVoteIdUI = () => {
            const res = normalizeUpdateIdInput(govVoteUpdateId.value);
            if (res.valid) {
                govVoteUpdateId.value = res.normalized;
                govVoteIdStatus.className = 'form-text text-success';
                govVoteIdStatus.textContent = 'Valid ID format';
            } else {
                govVoteIdStatus.className = 'form-text text-danger';
                govVoteIdStatus.textContent = 'Invalid ID format';
            }
            saveGovVoteDraft();
        };
        govVoteUpdateId.addEventListener('blur', validateVoteIdUI);
        govVoteUpdateId.addEventListener('input', debounce(validateVoteIdUI, 300));
    }

    if (btnGovSend) btnGovSend.addEventListener('click', onSendGovernanceTransaction);

    document.querySelectorAll('button[data-bs-toggle="tab"]').forEach(tabBtn => {
        if (tabBtn.id === 'tab-gov-update-btn' || tabBtn.id === 'tab-gov-vote-btn') {
            tabBtn.addEventListener('shown.bs.tab', function (e) {
                const isUpdate = e.target.id === 'tab-gov-update-btn';
                if (btnGovSend) {
                    btnGovSend.textContent = isUpdate ? 'Sign & Submit Update' : 'Sign & Submit Vote';
                }
                if (!isUpdate) {
                    refreshGovernanceAdvisory();
                }
            });
        }
    });

    window.addEventListener('govPreviewResponse', (e) => {
        const data = e.detail;
        if (data.status === 'ok' && data.update_id) {
            handlePreviewSuccess(data.update_id);
        } else if (data.status === 'error') {
            handlePreviewError(data.error);
        }
    });

    window.addEventListener('govStatusResponse', (e) => {
        const raw = e.detail;
        const result = normalizeGovernanceAdvisory(raw);
        if (result.error) {
            _proposalsState.status = 'error';
            _proposalsState.errorMessage = result.error;
            _proposalsState.stale = _proposalsState.proposals.length > 0;
        } else {
            governanceAdvisory = raw;
            _proposalsState.status = 'loaded';
            _proposalsState.proposals = result.proposals;
            _proposalsState.lastRefreshedAt = new Date();
            _proposalsState.stale = false;
            _proposalsState.errorMessage = null;
        }

        updateGovAdvisories();
        renderProposals();
        checkSelectedProposalStillPending();
    });

    // Initial panel state check (event-driven updates happen via enablePanels/setWallet/SEQUENCE handler)
    checkGovPanelState();

    restoreGovDraft();
}

function checkGovPanelState() {
    const panel = getGovPanel();
    if (!panel) return;
    const hasSeq = pendingSequence !== null || !isNaN(parseInt(statSequence.textContent));

    // Debug logs for greyed out troubleshooting
    console.log(`[GovPanel Criteria] isConnected: ${Boolean(isConnected)}`);
    console.log(`[GovPanel Criteria] currentKeyPair: ${Boolean(currentKeyPair && currentKeyPair.priv)}`);
    console.log(`[GovPanel Criteria] hasSeq: ${Boolean(hasSeq)} (pending=${pendingSequence}, text='${statSequence.textContent}')`);

    const isReady = isConnected && currentKeyPair && hasSeq;
    if (isReady) {
        console.log(`[GovPanel] All criteria met. Enabling gov panel.`);
        panel.classList.remove('disabled');
    } else {
        console.log(`[GovPanel] Criteria not met. Disabling gov panel.`);
        panel.classList.add('disabled');
    }
}

function normalizeGovernanceAdvisory(raw) {
    if (!raw || typeof raw !== 'object') return { error: "Invalid response format" };
    if (raw.error) return { error: raw.error };
    if (!Array.isArray(raw.pending_updates)) return { error: "Missing pending_updates array" };
    if (!Array.isArray(raw.votes)) return { error: "Missing votes array" };

    const votesByUid = {};
    raw.votes.forEach(v => {
        if (!votesByUid[v.update_id]) Object.defineProperty(votesByUid, v.update_id, { value: new Set(), enumerable: true });
        votesByUid[v.update_id].add(v.voter_pubkey);
    });

    // Explicitly fallback if approval_threshold was not added by node
    let threshold = raw.approval_threshold;
    if (typeof threshold !== 'number') {
        const nValidators = Array.isArray(raw.active_validators) ? raw.active_validators.length : 1;
        threshold = Math.floor(nValidators / 2) + 1;
    }

    const proposals = [];
    raw.pending_updates.forEach(pu => {
        const revisionCount = Array.isArray(pu.rule_revisions) ? pu.rule_revisions.length : 0;
        let revPreview = "";
        if (revisionCount > 0 && typeof pu.rule_revisions[0] === 'string') {
            const firstLine = pu.rule_revisions[0].split('\n')[0].trim();
            revPreview = firstLine.substring(0, 60) + (firstLine.length > 60 ? '...' : '');
        }

        let patchSummary = null;
        if (pu.host_contract_patch) {
            patchSummary = Object.entries(pu.host_contract_patch)
                .map(([k, v]) => {
                    if (k === 'input_contract_version') return `icv=${v}`;
                    return `${k}=${v}`;
                }).join(', ');
        }

        const count = votesByUid[pu.update_id] ? votesByUid[pu.update_id].size : 0;
        const status = (raw.lifecycle && raw.lifecycle[pu.update_id]) ? raw.lifecycle[pu.update_id] : 'pending';

        proposals.push({
            updateId: pu.update_id,
            displayId: pu.update_id.substring(0, 10) + "…" + pu.update_id.substring(56),
            activateAtHeight: pu.activate_at_height,
            revisionCount: revisionCount,
            revisions: pu.rule_revisions || [],
            revisionPreview: revPreview,
            hostContractPatch: pu.host_contract_patch || null,
            patchSummary: patchSummary,
            approvalCount: count,
            approvalThreshold: threshold,
            status: status,
            isSelectable: status === 'pending'
        });
    });

    // Sort: primary activateAtHeight asc, secondary updateId asc
    proposals.sort((a, b) => {
        if (a.activateAtHeight !== b.activateAtHeight) return a.activateAtHeight - b.activateAtHeight;
        if (a.updateId < b.updateId) return -1;
        if (a.updateId > b.updateId) return 1;
        return 0;
    });

    return { error: null, proposals };
}

function refreshGovernanceAdvisory() {
    if (!isConnected) return;
    const now = Date.now();
    if (now < _govRefreshThrottleUntil) return;
    _govRefreshThrottleUntil = now + 5000; // 5s throttle

    _proposalsState.status = 'loading';
    _proposalsState.requestNonce++;
    renderProposals();
    sendRpc("getgovernance");
}

function fetchGovernanceAdvisory() {
    refreshGovernanceAdvisory();
}

function updateGovAdvisories() {
    if (!governanceAdvisory || !govHeightAdvisory) return;
    const heightRes = validateUint64DecimalString(govActivateHeight.value);
    if (heightRes.valid) {
        const minH = governanceAdvisory.min_activation_height_for_next_update || 0;
        if (heightRes.value < minH) {
            govHeightAdvisory.textContent = `Warning: height is below minimum ${minH} for current chain tip.`;
        } else {
            govHeightAdvisory.textContent = '';
        }
    } else {
        govHeightAdvisory.textContent = '';
    }
}

function addRevisionEditor(content = "") {
    if (revisionEditors.length >= GOV_LIMITS.MAX_REVISIONS) return;

    const idx = revisionEditors.length;
    const block = document.createElement('div');
    block.className = 'revision-block mb-2';
    block.innerHTML = `
        <div class="d-flex justify-content-between mb-1">
            <span class="fw-bold">Revision [${idx}]</span>
            ${idx > 0 ? `<button type="button" class="btn btn-sm btn-outline-danger btn-remove-revision">Remove</button>` : ''}
        </div>
        <textarea class="gov-revision"></textarea>
        <span class="revision-status"></span>
    `;

    govRevisionsContainer.appendChild(block);

    const ta = block.querySelector('.gov-revision');
    ta.value = content;
    const cm = CodeMirror.fromTextArea(ta, {
        mode: "simple",
        theme: "material-ocean",
        lineNumbers: true,
        lineWrapping: true,
        indentUnit: 4,
        viewportMargin: Infinity
    });

    revisionEditors.push(cm);

    if (idx > 0) {
        block.querySelector('.btn-remove-revision').addEventListener('click', () => {
            block.remove();
            revisionEditors = revisionEditors.filter(e => e !== cm);
            triggerPreviewUpdate();
            // Need to re-index labels
            const blocks = govRevisionsContainer.querySelectorAll('.revision-block');
            blocks.forEach((b, i) => {
                b.querySelector('.fw-bold').textContent = `Revision [${i}]`;
            });
        });
    }

    cm.on('change', () => {
        validateRevisionBlock(cm, block);
        triggerPreviewUpdate();
    });

    validateRevisionBlock(cm, block);
}

function validateRevisionBlock(cm, block) {
    const status = block.querySelector('.revision-status');
    const val = cm.getValue().trim();
    if (!val) {
        status.className = 'revision-status text-danger fw-bold';
        status.textContent = 'Empty revision';
    } else {
        const blen = new Blob([val]).size;
        const kbStr = (blen / 1024).toFixed(1);
        if (blen > GOV_LIMITS.MAX_REVISION_BYTES) {
            status.className = 'revision-status text-danger fw-bold';
            status.textContent = `Too large (${kbStr}KB > ${Math.round(GOV_LIMITS.MAX_REVISION_BYTES / 1024)}KB)`;
        } else {
            status.className = 'revision-status text-success';
            status.textContent = `✓ (${kbStr}KB)`;
        }
    }
}

function usePreviewIdInVote() {
    if (!latestPreview.updateId) return;
    // Verify that the preview matches the current draft fingerprint
    const draft = createDraftFromUI();
    const logicalPayload = normalizeConsensusRuleUpdatePayloadForId(draft);
    if (logicalPayload) {
        const fp = computeDraftFingerprint(logicalPayload);
        if (latestPreview.fingerprint !== fp) return;
    }
    const voteTabBtn = document.getElementById('tab-gov-vote-btn');
    if (voteTabBtn) {
        const bsTab = new bootstrap.Tab(voteTabBtn);
        bsTab.show();
    }
    if (govVoteUpdateId) {
        govVoteUpdateId.value = latestPreview.updateId;
        govVoteUpdateId.dispatchEvent(new Event('blur'));
    }
}

// Strict Validators

// Validates a decimal string as a safe-integer subset of uint64 range.
// Rejects whitespace, decimals, signs. Caps at Number.MAX_SAFE_INTEGER.
function validateUint64DecimalString(str) {
    if (typeof str !== 'string' && typeof str !== 'number') return { valid: false, error: 'Must be a string or number' };
    const raw = String(str);
    // Reject if raw input has leading/trailing whitespace
    if (raw !== raw.trim()) {
        return { valid: false, error: 'Must not contain leading or trailing whitespace.' };
    }
    if (!/^[0-9]+$/.test(raw)) {
        return { valid: false, error: 'Must contain only digits (no spaces, decimals, or signs).' };
    }
    const val = Number(raw);
    if (!Number.isFinite(val) || val < 1) {
        return { valid: false, error: 'Must be >= 1.' };
    }
    if (val > Number.MAX_SAFE_INTEGER) {
        return { valid: false, value: null, error: 'Value exceeds MAX_SAFE_INTEGER; unsupported by this wallet.' };
    }
    return { valid: true, value: val, error: null };
}

function normalizeUpdateIdInput(raw) {
    if (!raw || typeof raw !== 'string') return { valid: false, error: 'Empty ID' };
    let norm = raw.trim();
    if (norm.startsWith('0x') || norm.startsWith('0X')) {
        norm = norm.substring(2);
    }
    norm = norm.toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(norm)) {
        return { valid: false, error: 'Must be 64 valid hex characters' };
    }
    return { valid: true, normalized: norm };
}

function buildHostContractPatchFromForm() {
    if (!govPatchEnable || !govPatchEnable.checked) return null;
    return {
        proof_scheme: "bls_header_sig",
        fork_choice_scheme: "height_then_hash",
        input_contract_version: 1
    };
}

function parseHostContractPatchRaw(raw) {
    raw = raw.trim();
    if (!raw) return { valid: true, patch: null };
    try {
        const obj = JSON.parse(raw);
        if (typeof obj !== 'object' || Array.isArray(obj) || obj === null) {
            return { valid: false, error: 'Must be a JSON object.' };
        }
        if (Object.keys(obj).length === 0) {
            return { valid: false, error: 'Empty object not allowed. Omit patch or provide at least one key.' };
        }

        const allowedKeys = ['proof_scheme', 'fork_choice_scheme', 'input_contract_version'];
        for (const k of Object.keys(obj)) {
            if (!allowedKeys.includes(k)) return { valid: false, error: `Key ${k} not allowed in host_contract_patch MVP.` };
        }
        if (obj.proof_scheme && obj.proof_scheme !== "bls_header_sig") return { valid: false, error: 'proof_scheme must be bls_header_sig' };
        if (obj.fork_choice_scheme && obj.fork_choice_scheme !== "height_then_hash") return { valid: false, error: 'fork_choice_scheme must be height_then_hash' };
        if (obj.input_contract_version !== undefined && (!Number.isInteger(obj.input_contract_version) || obj.input_contract_version !== 1)) {
            return { valid: false, error: 'input_contract_version must be integer 1' };
        }

        return { valid: true, patch: obj };
    } catch (e) {
        return { valid: false, error: `Invalid JSON: ${e.message}` };
    }
}

function validateConsensusRuleUpdateDraft(draft) {
    const errors = [];
    if (!Array.isArray(draft.rule_revisions) || draft.rule_revisions.length === 0) {
        errors.push("Missing rule revisions");
    } else {
        if (draft.rule_revisions.length > GOV_LIMITS.MAX_REVISIONS) errors.push(`Max ${GOV_LIMITS.MAX_REVISIONS} revisions exceeded.`);
        let totalBytes = 0;
        draft.rule_revisions.forEach((r, idx) => {
            if (typeof r !== 'string' || r.trim().length === 0) {
                errors.push(`Revision [${idx}] cannot be empty.`);
            } else {
                const blen = new Blob([r]).size;
                totalBytes += blen;
                if (blen > GOV_LIMITS.MAX_REVISION_BYTES) errors.push(`Revision [${idx}] is too large (>${Math.round(GOV_LIMITS.MAX_REVISION_BYTES / 1024)}KB).`);
            }
        });
        if (totalBytes > GOV_LIMITS.MAX_TOTAL_PAYLOAD_BYTES) errors.push("Total payload exceeds 500KB.");
    }

    const heightRes = validateUint64DecimalString(draft.activate_at_height);
    if (!heightRes.valid) {
        errors.push("Activation Height error: " + heightRes.error);
    }

    // Self-contained patch validation
    if (draft.host_contract_patch !== undefined && draft.host_contract_patch !== null) {
        const p = draft.host_contract_patch;
        if (typeof p !== 'object' || Array.isArray(p)) {
            errors.push("host_contract_patch must be an object.");
        } else {
            const allowedKeys = ['proof_scheme', 'fork_choice_scheme', 'input_contract_version'];
            for (const k of Object.keys(p)) {
                if (!allowedKeys.includes(k)) errors.push(`Patch key '${k}' not allowed in MVP.`);
            }
            if (p.proof_scheme && p.proof_scheme !== 'bls_header_sig') errors.push('proof_scheme must be bls_header_sig');
            if (p.fork_choice_scheme && p.fork_choice_scheme !== 'height_then_hash') errors.push('fork_choice_scheme must be height_then_hash');
            if (p.input_contract_version !== undefined && (!Number.isInteger(p.input_contract_version) || p.input_contract_version !== 1)) {
                errors.push('input_contract_version must be integer 1');
            }
        }
    }

    return { valid: errors.length === 0, errors };
}

function validateConsensusRuleVoteDraft(draft) {
    const res = normalizeUpdateIdInput(draft.update_id);
    if (!res.valid) return { valid: false, errors: [res.error] };
    return { valid: true, errors: [] };
}

function getRevisionsFromEditors() {
    return revisionEditors.map(ed => ed.getValue().trim());
}

function createDraftFromUI() {
    let patch = null;
    // Gate on toggle: patch only participates if enabled
    if (!govPatchEnable || !govPatchEnable.checked) {
        patch = null;
    } else if (govPatchAdvanced && govPatchAdvanced.open && govPatchRaw) {
        const patchRes = parseHostContractPatchRaw(govPatchRaw.value);
        if (patchRes.valid) patch = patchRes.patch;
    } else {
        patch = buildHostContractPatchFromForm();
    }

    return {
        rule_revisions: getRevisionsFromEditors(),
        activate_at_height: govActivateHeight ? govActivateHeight.value : "",
        ...(patch ? { host_contract_patch: patch } : {})
    };
}

function computeDraftFingerprint(logicalPayload) {
    return canonicalize(logicalPayload);
}

function normalizeConsensusRuleUpdatePayloadForId(draft) {
    const heightRes = validateUint64DecimalString(draft.activate_at_height);
    if (!heightRes.valid) return null;

    const payload = {
        rule_revisions: draft.rule_revisions,
        activate_at_height: heightRes.value,
    };
    if (draft.host_contract_patch) {
        payload.host_contract_patch = draft.host_contract_patch;
    }
    return payload;
}

// Preview caching / fetching

let fetchPreviewTimeout = null;
function triggerPreviewUpdate() {
    saveGovDraft();
    updateGovAdvisories();
    clearTimeout(fetchPreviewTimeout);
    fetchPreviewTimeout = setTimeout(() => {
        const draft = createDraftFromUI();
        const valRes = validateConsensusRuleUpdateDraft(draft);
        if (!valRes.valid) {
            setPreviewStatus('invalid draft', 'invalid', '');
            latestPreview.status = 'invalid';
            if (btnPasteDraftId) btnPasteDraftId.disabled = true;
            if (btnUsePreviewId) btnUsePreviewId.disabled = true;
            return;
        }

        const payload = normalizeConsensusRuleUpdatePayloadForId(draft);
        if (payload) {
            fetchUpdateIdPreview(payload);
        }
    }, 300);
}

function setPreviewStatus(text, stateClass, updateIdHex) {
    if (!govPreviewStatus) return;
    govPreviewStatus.textContent = text;
    govPreviewStatus.className = `form-text mt-2 fw-bold ${stateClass}`;

    if (govPreviewId) {
        govPreviewId.value = updateIdHex;
    }
}

function fetchUpdateIdPreview(logicalPayload) {
    const fingerprint = computeDraftFingerprint(logicalPayload);

    // Quick cache return
    if (latestPreview.fingerprint === fingerprint && latestPreview.status === 'ok') {
        setPreviewStatus('ready', 'ready', latestPreview.updateId);
        if (btnPasteDraftId) btnPasteDraftId.disabled = false;
        if (btnUsePreviewId) btnUsePreviewId.disabled = false;
        return;
    }

    previewNonce++;
    const currentNonce = previewNonce;

    setPreviewStatus('computing...', 'computing', '');
    if (btnPasteDraftId) btnPasteDraftId.disabled = true;
    if (btnUsePreviewId) btnUsePreviewId.disabled = true;

    if (!isConnected) {
        setPreviewStatus('preview unavailable', 'invalid', '');
        return;
    }

    fetchGovernanceAdvisory();

    // Store sent fingerprint so response handler uses our payload, not echoed data
    _pendingPreview = { nonce: currentNonce, sentFingerprint: fingerprint };

    try {
        sendRpc("getupdateid " + JSON.stringify(logicalPayload));
    } catch (e) {
        _pendingPreview = null;
        setPreviewStatus('preview unavailable', 'error', '');
    }
}

function handlePreviewSuccess(updateId) {
    // Use the sent fingerprint, not the echoed payload
    if (!_pendingPreview || _pendingPreview.nonce !== previewNonce) {
        return; // stale
    }

    latestPreview = {
        fingerprint: _pendingPreview.sentFingerprint,
        updateId: updateId,
        status: 'ok'
    };
    _pendingPreview = null;

    setPreviewStatus('ready', 'ready', updateId);
    if (btnPasteDraftId) btnPasteDraftId.disabled = false;
    if (btnUsePreviewId) btnUsePreviewId.disabled = false;
    saveGovDraft();
}

function handlePreviewError(errorStr) {
    _pendingPreview = null;
    setPreviewStatus(`rpc error: ${errorStr}`, 'error', '');
    latestPreview.status = 'error';
    if (btnPasteDraftId) btnPasteDraftId.disabled = true;
    if (btnUsePreviewId) btnUsePreviewId.disabled = true;
}

// Transaction Builders

function buildConsensusRuleUpdateTx(draft) {
    // Run full validation defensively — prevents signing malformed payloads
    const valRes = validateConsensusRuleUpdateDraft(draft);
    if (!valRes.valid) throw new Error("Draft validation failed: " + valRes.errors.join('; '));

    const heightRes = validateUint64DecimalString(draft.activate_at_height);
    if (!heightRes.valid) throw new Error("Invalid activate_at_height: " + heightRes.error);

    const body = {
        tx_type: "consensus_rule_update",
        rule_revisions: draft.rule_revisions,
        activate_at_height: heightRes.value
    };

    if (draft.host_contract_patch) {
        body.host_contract_patch = draft.host_contract_patch;
    }
    return body;
}

function buildConsensusRuleVoteTx(draft) {
    const idRes = normalizeUpdateIdInput(draft.update_id);
    if (!idRes.valid) throw new Error("Invalid update_id: " + idRes.error);
    // Defensive: reject approve!==true even though the UI never sets it
    if (draft.approve !== undefined && draft.approve !== true) {
        throw new Error("approve=false is not supported in v1 governance");
    }

    return {
        tx_type: "consensus_rule_vote",
        update_id: idRes.normalized,
        approve: true
    };
}

// Accepts privKeyBytes as Uint8Array (in-memory key material, never from DOM).
function buildSignedEnvelope(txBody, senderPub, seq, expiration, privKeyBytes) {
    if (typeof seq !== 'number' || !Number.isInteger(seq)) throw new Error("sequence_number must be an integer");
    if (typeof expiration !== 'number' || !Number.isInteger(expiration)) throw new Error("expiration_time must be an integer");
    if (!Number.isInteger(tipHeight)) throw new Error("chain height unknown; refresh the account first");
    if (typeof senderPub !== 'string' || senderPub.length !== 96 || !/^[0-9a-f]{96}$/.test(senderPub)) {
        throw new Error("sender_pubkey must be 96-char lowercase hex");
    }
    if (senderPub !== bytesToHex(currentKeyPair.pub)) throw new Error("sender_pubkey does not match connected wallet");
    if (!(privKeyBytes instanceof Uint8Array) || privKeyBytes.length !== 32) {
        throw new Error("privKeyBytes must be a 32-byte Uint8Array");
    }

    if (txBody.tx_type === 'consensus_rule_update') {
        if (!Array.isArray(txBody.rule_revisions) || txBody.rule_revisions.length === 0) throw new Error("rule_revisions array must be non-empty");
        txBody.rule_revisions.forEach((r) => {
            if (typeof r !== 'string' || r.length === 0) throw new Error("rule_revisions must contain non-empty strings");
        });
        if (typeof txBody.activate_at_height !== 'number' || txBody.activate_at_height < 1) throw new Error("activate_at_height must be integer >= 1");
        if (txBody.host_contract_patch !== undefined && typeof txBody.host_contract_patch !== 'object') throw new Error("host_contract_patch must be object or absent");
    } else if (txBody.tx_type === 'consensus_rule_vote') {
        if (!/^[0-9a-f]{64}$/.test(txBody.update_id)) throw new Error("update_id must be 64-char lowercase hex");
        if (txBody.approve !== true) throw new Error("approve must be true");
    }

    const signingDict = {
        sender_pubkey: senderPub,
        sequence_number: seq,
        expiration_time: expiration,
        expire_at_height: tipHeight + DEFAULT_EXPIRY_BLOCKS,
        fee_limit: "0",
        ...txBody
    };

    const canonicalPayload = canonicalize(signingDict);
    const msgHashBytes = sha256(new TextEncoder().encode(canonicalPayload));
    const signatureBytes = bls.sign(msgHashBytes, privKeyBytes);

    return {
        ...signingDict,
        signature: bytesToHex(signatureBytes)
    };
}

function formatConsensusRuleUpdateSummary(txBody, previewId) {
    const patchInfo = txBody.host_contract_patch
        ? Object.entries(txBody.host_contract_patch).map(([k, v]) => `${k}=${v}`).join(', ')
        : 'Absent';

    let revSummary = '';
    txBody.rule_revisions.forEach((r, i) => {
        const snippet = r.substring(0, 80) + (r.length > 80 ? '...' : '');
        revSummary += `  [${i}]: ${snippet}\n`;
    });

    return `Transaction Type: consensus_rule_update\n`
        + `Activation Height: ${txBody.activate_at_height}\n`
        + `Revision Count: ${txBody.rule_revisions.length}\n`
        + `Revisions:\n${revSummary}`
        + `Host Contract Patch: ${patchInfo}\n`
        + `Derived update_id: ${previewId || "preview unavailable"}`;
}

function formatConsensusRuleVoteSummary(txBody) {
    return `Transaction Type: consensus_rule_vote\n`
        + `Target update_id: ${txBody.update_id}\n`
        + `Vote: Approval (true)`;
}

// Send Governance Transaction

async function onSendGovernanceTransaction() {
    if (!isConnected || !currentKeyPair) {
        log("Not connected or no wallet generated.", "error");
        return;
    }

    const activeTab = document.querySelector('#govTabs .nav-link.active').id === 'tab-gov-update-btn' ? 'update' : 'vote';

    let draft, txBody, confirmationText;

    if (activeTab === 'update') {
        draft = createDraftFromUI();
        const valRes = validateConsensusRuleUpdateDraft(draft);
        if (!valRes.valid) {
            log("Draft is invalid:\n" + valRes.errors.join('\n'), "error");
            return;
        }

        const logicalPayloadForPreview = normalizeConsensusRuleUpdatePayloadForId(draft);
        const fp = computeDraftFingerprint(logicalPayloadForPreview);

        let usablePreviewId = (latestPreview.status === 'ok' && latestPreview.fingerprint === fp) ? latestPreview.updateId : null;

        if (!usablePreviewId && fp) {
            log("Fetching fresh preview before confirm...", "warn");
            fetchUpdateIdPreview(logicalPayloadForPreview);
            // Wait for preview response or timeout (replaces fixed 600ms)
            usablePreviewId = await new Promise(resolve => {
                const onPreview = (e) => {
                    if (e.detail.status === 'ok' && e.detail.update_id) {
                        resolve(e.detail.update_id);
                    } else {
                        resolve(null);
                    }
                    window.removeEventListener('govPreviewResponse', onPreview);
                };
                window.addEventListener('govPreviewResponse', onPreview);
                setTimeout(() => {
                    window.removeEventListener('govPreviewResponse', onPreview);
                    resolve(null);
                }, 2000);
            });
        }

        txBody = buildConsensusRuleUpdateTx(draft);
        confirmationText = formatConsensusRuleUpdateSummary(txBody, usablePreviewId);

        if (!usablePreviewId) {
            const confirmed = await customConfirm("Update ID preview is unavailable. The transaction can still be submitted, but you will not see the derived update_id until it appears on-chain. Continue?");
            if (!confirmed) return;
        }

        // Assert logical payload fingerprint from txBody matches
        const txLogicalPayload = {
            rule_revisions: txBody.rule_revisions,
            activate_at_height: txBody.activate_at_height,
            ...(txBody.host_contract_patch ? { host_contract_patch: txBody.host_contract_patch } : {})
        };
        if (computeDraftFingerprint(txLogicalPayload) !== fp) {
            throw new Error("Logical payload fingerprint mismatch before signing");
        }

    } else {
        draft = { update_id: govVoteUpdateId.value };
        const valRes = validateConsensusRuleVoteDraft(draft);
        if (!valRes.valid) {
            log("Invalid update ID:\n" + valRes.errors.join('\n'), "error");
            return;
        }
        txBody = buildConsensusRuleVoteTx(draft);
        confirmationText = formatConsensusRuleVoteSummary(txBody);
    }

    const confirmed = await customConfirm("Please review the transaction details:\n\n" + confirmationText + "\n\nSign and submit?");
    if (!confirmed) return;

    let seq = pendingSequence !== null ? pendingSequence : parseInt(statSequence.textContent);
    if (isNaN(seq)) seq = 0;

    const expiration = Math.floor(Date.now() / 1000) + (10 * 60);
    const senderPub = bytesToHex(currentKeyPair.pub);

    try {
        const signedEnvelope = buildSignedEnvelope(txBody, senderPub, seq, expiration, currentKeyPair.priv);
        if (GOV_DEBUG) {
            console.log("GOV_DEBUG: signing envelope => ", signedEnvelope);
        }

        // Set pending state BEFORE sending so the global handler can track it
        _pendingGovTx = { seq, activeTab };

        const fullTxJson = JSON.stringify(signedEnvelope);
        sendRpc("sendtx " + fullTxJson);
        log(`Sending governance transaction...`, "warn");

    } catch (e) {
        _pendingGovTx = null;
        log(`[SIGNING ERROR] ${e.message}`, "error");
    }
}

function clearGovInputs(tab) {
    if (tab === 'update') {
        govActivateHeight.value = "";
        govPatchEnable.checked = false;
        govPatchFields.style.display = 'none';
        govPatchAdvanced.style.display = 'none';
        govPatchRaw.value = "";

        govRevisionsContainer.innerHTML = '';
        revisionEditors = [];
        addRevisionEditor("");
        latestPreview = { fingerprint: null, updateId: null, status: 'idle' };
        setPreviewStatus('Waiting for valid draft...', 'idle', '');
        saveGovDraft();
    } else {
        govVoteUpdateId.value = "";
        govVoteIdStatus.textContent = "";
        localStorage.removeItem('tau_gov_vote_draft_v1');
    }
}

// Saves update-tab draft only. Vote is saved separately.
function saveGovDraft() {
    const draft = createDraftFromUI();
    const saveObj = {
        rule_revisions: draft.rule_revisions,
        activate_at_height: draft.activate_at_height,
        host_contract_patch_enabled: govPatchEnable ? govPatchEnable.checked : false,
        host_contract_patch_raw: govPatchRaw ? govPatchRaw.value : "",
    };
    localStorage.setItem('tau_gov_update_draft_v1', JSON.stringify(saveObj));
}

function saveGovVoteDraft() {
    localStorage.setItem('tau_gov_vote_draft_v1', govVoteUpdateId ? govVoteUpdateId.value : "");
}

function restoreGovDraft() {
    try {
        const uvStr = localStorage.getItem('tau_gov_vote_draft_v1');
        if (uvStr && govVoteUpdateId) {
            govVoteUpdateId.value = uvStr;
            govVoteUpdateId.dispatchEvent(new Event('blur'));
        }

        const upStr = localStorage.getItem('tau_gov_update_draft_v1');
        if (upStr) {
            const obj = JSON.parse(upStr);
            if (govActivateHeight) govActivateHeight.value = obj.activate_at_height || "";
            if (govPatchEnable) {
                govPatchEnable.checked = obj.host_contract_patch_enabled || false;
                govPatchFields.style.display = govPatchEnable.checked ? 'block' : 'none';
                govPatchAdvanced.style.display = govPatchEnable.checked ? 'block' : 'none';
            }
            if (govPatchRaw) govPatchRaw.value = obj.host_contract_patch_raw || "";

            // Restore editors — handle zero revisions with fallback
            govRevisionsContainer.innerHTML = '';
            revisionEditors = [];
            if (Array.isArray(obj.rule_revisions) && obj.rule_revisions.length > 0) {
                obj.rule_revisions.forEach(rev => addRevisionEditor(rev));
            } else {
                addRevisionEditor("");
            }

            // Re-run preview, never trust persisted preview status
            latestPreview = { fingerprint: null, updateId: null, status: 'idle' };
            triggerPreviewUpdate();
        }
    } catch (e) {
        console.warn("Failed to restore governance draft", e);
    }
}

function renderProposals() {
    if (!isConnected) {
        pNotLoaded.style.display = 'block';
        pLoading.style.display = 'none';
        pEmpty.style.display = 'none';
        pError.style.display = 'none';
        pList.style.display = 'none';
        pStale.style.display = 'none';
        if (btnRefreshProposals) btnRefreshProposals.disabled = true;
        if (govValidatorBanner) govValidatorBanner.style.display = 'none';
        return;
    }

    if (btnRefreshProposals) btnRefreshProposals.disabled = false;

    // Validator Banner
    if (govValidatorBanner) {
        // Temporarily everyone is validator
        govValidatorBanner.style.display = 'none';
    }

    if (_proposalsState.status === 'not_loaded') {
        pNotLoaded.style.display = 'block';
        pLoading.style.display = 'none';
        pEmpty.style.display = 'none';
        pError.style.display = 'none';
        pList.style.display = 'none';
        pStale.style.display = 'none';
        return;
    }

    if (_proposalsState.status === 'loading') {
        pNotLoaded.style.display = 'none';
        pLoading.style.display = 'block';
        pEmpty.style.display = 'none';
        pError.style.display = 'none';
        pList.style.display = 'none';
        pStale.style.display = 'none';
        return;
    }

    if (_proposalsState.status === 'error' && !_proposalsState.stale) {
        pNotLoaded.style.display = 'none';
        pLoading.style.display = 'none';
        pEmpty.style.display = 'none';
        pError.style.display = 'block';
        pList.style.display = 'none';
        pErrorMsg.textContent = _proposalsState.errorMessage || "Unknown RPC error mapping governance data.";
        pStale.style.display = 'none';
        return;
    }

    // Render loaded (or stale) list
    pNotLoaded.style.display = 'none';
    pLoading.style.display = 'none';
    pError.style.display = 'none';

    if (_proposalsState.stale) {
        pStale.style.display = 'block';
    } else {
        pStale.style.display = 'none';
    }

    if (_proposalsState.lastRefreshedAt) {
        const t = _proposalsState.lastRefreshedAt;
        govProposalsTimestamp.textContent = `Last refreshed at ${t.toLocaleTimeString()}`;
    }

    const selectableProposals = _proposalsState.proposals.filter(p => p.isSelectable);

    if (selectableProposals.length === 0) {
        pEmpty.style.display = 'block';
        pList.style.display = 'none';
        return;
    }

    pEmpty.style.display = 'none';
    pList.style.display = 'block';
    pList.innerHTML = '';

    selectableProposals.forEach(p => {
        const row = document.createElement('div');
        row.className = 'proposal-row';
        if (_selectedProposal.updateId === p.updateId && _selectedProposal.sourcedFromList) {
            row.classList.add('proposal-selected');
        }

        let badges = '';
        if (p.patchSummary) {
            badges += `<span class="badge bg-secondary proposal-patch-badge" title="Patch: ${p.patchSummary}">patch</span>`;
        }
        if (p.revisionCount > 1) {
            badges += `<span class="badge bg-info proposal-patch-badge">+${p.revisionCount - 1} rev.</span>`;
        }

        const thrish = `<span class="proposal-approvals">${p.approvalCount} / ${p.approvalThreshold}</span>`;

        row.innerHTML = `
             <div class="d-flex justify-content-between align-items-center mb-1">
                 <span class="fw-bold font-monospace text-primary">${p.displayId}</span>
                 <div class="d-flex align-items-center gap-2">
                     <span class="small text-muted">Height: ${p.activateAtHeight}</span>
                     ${thrish}
                 </div>
             </div>
             <div class="small">
                 ${badges}
                 <span class="text-muted fst-italic">${escapeHtml(p.revisionPreview)}</span>
             </div>
         `;

        row.addEventListener('click', () => {
            const nextSibling = row.nextElementSibling;
            if (nextSibling && nextSibling.classList.contains('proposal-detail-drawer')) {
                nextSibling.remove();
            } else {
                renderProposalDetail(p, row);
            }
        });

        pList.appendChild(row);
    });
}

function escapeHtml(unsafe) {
    if (!unsafe) return "";
    return unsafe
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

function renderProposalDetail(proposal, rowElement) {
    // Close other drawers
    document.querySelectorAll('.proposal-detail-drawer').forEach(el => el.remove());

    const drawer = document.createElement('div');
    drawer.className = 'proposal-detail-drawer';

    let revisionsHtml = '';
    proposal.revisions.forEach((r, idx) => {
        revisionsHtml += `
             <div class="mb-1"><span class="badge bg-dark">Revision [${idx}]</span></div>
             <pre class="proposal-revision-pre mb-2">${escapeHtml(r)}</pre>
         `;
    });

    const pct = Math.min(100, (proposal.approvalCount / proposal.approvalThreshold) * 100);

    drawer.innerHTML = `
        <div class="proposal-detail-header">
            <span class="fw-bold">Proposal Detail</span>
            <span class="badge bg-info">${proposal.status}</span>
        </div>
        <div class="mb-2">
            <label class="small text-muted">Full Update ID</label>
            <div class="input-group input-group-sm">
                <input type="text" class="form-control font-monospace" readonly value="${proposal.updateId}">
                <button class="btn btn-outline-secondary btn-sm btn-copy-prop" title="Copy">📋</button>
                <button class="btn btn-primary btn-sm btn-vote-prop">Vote for this proposal</button>
            </div>
        </div>
        <div class="mb-2">
            <label class="small text-muted">Activation Height</label>
            <div>${proposal.activateAtHeight}</div>
        </div>
        <div class="mb-2">
            <label class="small text-muted">Recorded Approvals</label>
            <div>${proposal.approvalCount} / ${proposal.approvalThreshold} (threshold for approval)</div>
            <div class="progress mt-1" style="height:6px">
                 <div class="progress-bar bg-success" role="progressbar" style="width: ${pct}%"></div>
            </div>
        </div>
        // <div class="mb-2">
        //     <label class="small text-muted">Host Contract Patch</label>
        //     <div class="font-monospace small bg-white p-1 border rounded">${proposal.patchSummary ? escapeHtml(proposal.patchSummary) : 'None'}</div>
        // </div>
        <div class="mb-2">
            <label class="small text-muted">Rule Revisions (${proposal.revisionCount})</label>
            <div class="small fst-italic mb-1">Only pending proposals can receive approval votes in v1.</div>
            ${revisionsHtml}
        </div>
    `;

    drawer.querySelector('.btn-copy-prop').addEventListener('click', (e) => {
        e.stopPropagation();
        navigator.clipboard.writeText(proposal.updateId).then(() => {
            log("Copied proposal ID to clipboard.", "success");
        });
    });

    drawer.querySelector('.btn-vote-prop').addEventListener('click', (e) => {
        e.stopPropagation();
        selectProposalForVote(proposal.updateId);
    });

    rowElement.parentNode.insertBefore(drawer, rowElement.nextSibling);
}

function selectProposalForVote(updateId) {
    const proposal = _proposalsState.proposals.find(p => p.updateId === updateId);
    if (!proposal) return;

    _selectedProposal = { updateId, sourcedFromList: true };
    if (govVoteUpdateId) {
        govVoteUpdateId.value = updateId;
        govVoteUpdateId.dispatchEvent(new Event('blur')); // validate
    }

    if (govSelectionSummary && govSelectedDisplayId) {
        govSelectionSummary.style.display = 'block';
        govSelectedDisplayId.textContent = proposal.displayId;
        govSelectionAdvisory.style.display = 'none';
    }

    renderProposals(); // update row selection styles

    // scroll to form
    if (govVoteUpdateId) {
        govVoteUpdateId.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
}

function clearProposalSelection() {
    _selectedProposal = { updateId: null, sourcedFromList: false };
    if (govSelectionSummary) {
        govSelectionSummary.style.display = 'none';
        govSelectionAdvisory.style.display = 'none';
    }
    renderProposals();
}

function checkSelectedProposalStillPending() {
    if (!_selectedProposal.sourcedFromList || !_selectedProposal.updateId) return;

    const stillExists = _proposalsState.proposals.find(p => p.updateId === _selectedProposal.updateId && p.isSelectable);

    if (govSelectionSummary && govSelectionAdvisory) {
        if (!stillExists) {
            govSelectionAdvisory.textContent = "This proposal is no longer pending.";
            govSelectionAdvisory.style.display = 'block';
            _selectedProposal.sourcedFromList = false;
        } else {
            govSelectionAdvisory.style.display = 'none';
            // update selection summary id in case
            govSelectedDisplayId.textContent = stillExists.displayId;
        }
    }

    // Live update the drawer if open
    const openDrawer = document.querySelector('.proposal-detail-drawer');
    if (openDrawer && stillExists) {
        const openedId = openDrawer.querySelector('input').value;
        if (openedId === stillExists.updateId) {
            const rowE = openDrawer.previousElementSibling;
            if (rowE) {
                openDrawer.remove();
                renderProposalDetail(stillExists, rowE);
            }
        }
    }
}

// ==========================================

// Call this function when the window loads
window.addEventListener('load', () => {
    initRuleTemplates();
    initGovRuleTemplates();
    initPolicyPanel();
    if (btnRefreshProposals) btnRefreshProposals.addEventListener('click', refreshGovernanceAdvisory);
    if (btnClearSelection) btnClearSelection.addEventListener('click', clearProposalSelection);

    if (govVoteUpdateId) {
        govVoteUpdateId.addEventListener('input', () => {
            if (_selectedProposal.sourcedFromList && govVoteUpdateId.value !== _selectedProposal.updateId) {
                // User manually edited the parsed selected input
                clearProposalSelection();
            }
        });
    }

    const btnShowRules = document.getElementById('btn-show-consensus-rules');
    if (btnShowRules) {
        btnShowRules.addEventListener('click', () => {
            const body = document.getElementById('rulesModalBody');
            if (body) {
                if (governanceAdvisory && governanceAdvisory.consensus_rules) {
                    body.textContent = governanceAdvisory.consensus_rules;
                } else {
                    body.textContent = "No rules loaded yet. Please wait for node connection.";
                }
            }
            const modalEl = document.getElementById('rulesModal');
            if (modalEl) {
                const modal = bootstrap.Modal.getOrCreateInstance(modalEl);
                modal.show();
            }
        });
    }
});
