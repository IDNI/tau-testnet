package org.tau.wallet

import android.os.Bundle
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.PrintWriter
import java.net.Socket
import java.security.SecureRandom
import kotlin.concurrent.thread
import android.content.SharedPreferences
import android.text.Editable
import android.text.TextWatcher
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.AutoCompleteTextView
import androidx.appcompat.app.AlertDialog
import java.util.ArrayDeque
import org.tau.wallet.crypto.Bls
import org.json.JSONArray
import org.json.JSONObject

import com.google.android.material.tabs.TabLayout
import android.view.View
import android.widget.LinearLayout

// Blocks a transaction stays includable for, counted from the tip the node
// reports. Mirrors tau_defs.DEFAULT_TX_EXPIRY_BLOCKS.
private const val DEFAULT_EXPIRY_BLOCKS = 1000
private const val TX_SIGNATURE_VERSION = "TAU_TX_V1"

class MainActivity : AppCompatActivity() {

    private lateinit var actHost: AutoCompleteTextView
    private lateinit var etPort: EditText
    private lateinit var tvPrivKeyHex: TextView
    private lateinit var tvPubKeyHex: TextView
    private lateinit var tvBalance: TextView
    private lateinit var tvHistory: TextView
    private lateinit var etRule: EditText
    private lateinit var actTo: AutoCompleteTextView
    private lateinit var etAmount: EditText
    private lateinit var etFeeLimit: EditText
    private lateinit var etCustomOps: EditText
    private lateinit var tabLayoutTx: TabLayout
    private lateinit var layoutTransfer: LinearLayout
    private lateinit var layoutRule: LinearLayout
    private lateinit var layoutCustom: LinearLayout

    private lateinit var tvResult: TextView
    private lateinit var actWallets: AutoCompleteTextView
    // cbRandomRule removed
    private lateinit var tvRuleValidationStatus: TextView

    private var privateKeyBytes: ByteArray? = null
    private var publicKeyHex: String? = null
    private val secureRandom = SecureRandom()

    // A transfer amount, the rule input i2 and the custom fee o8 are bv[24]
    // (max 2^24 - 1 = 16777215); an account balance can be larger.
    private val MAX_TRANSFER_AMOUNT = 16_777_215L

    private lateinit var sharedPreferences: SharedPreferences
    private val wallets = mutableMapOf<String, String>()
    private lateinit var walletAdapter: ArrayAdapter<String>
    private var isRuleValid = true
    private var selectedWalletName: String? = null


    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        sharedPreferences = getSharedPreferences("tau_wallet", MODE_PRIVATE)

        actHost = findViewById(R.id.actHost)
        setupHostDropdown()
        etPort = findViewById(R.id.etPort)
        tvPrivKeyHex = findViewById(R.id.tvPrivKeyHex)
        tvPubKeyHex = findViewById(R.id.tvPubKeyHex)
        tvBalance = findViewById(R.id.tvBalance)
        tvHistory = findViewById(R.id.tvHistory)
        etRule = findViewById(R.id.etRule)
        actTo = findViewById(R.id.actTo)
        setupRecipientValidation()
        etAmount = findViewById(R.id.etAmount)
        etFeeLimit = findViewById(R.id.etFeeLimit)
        etCustomOps = findViewById(R.id.etCustomOps)
        
        tabLayoutTx = findViewById(R.id.tabLayoutTx)
        layoutTransfer = findViewById(R.id.layoutTransfer)
        layoutRule = findViewById(R.id.layoutRule)
        layoutCustom = findViewById(R.id.layoutCustom)
        
        tvResult = findViewById(R.id.tvResult)
        actWallets = findViewById(R.id.actWallets)
        // cbRandomRule removed
        tvRuleValidationStatus = findViewById(R.id.tvRuleValidationStatus)
        
        setupTabs()

        findViewById<Button>(R.id.btnGenerateRule).setOnClickListener { 
             etRule.setText(generateRandomTauRule()) 
        }
        findViewById<Button>(R.id.btnFetchPeers).setOnClickListener { 
             queryAllAccounts(verbose = true) 
        }

        findViewById<Button>(R.id.btnGenKey).setOnClickListener { generateKeypair() }
        findViewById<Button>(R.id.btnBalance).setOnClickListener { queryBalance() }
        findViewById<Button>(R.id.btnHistory).setOnClickListener { queryHistory() }
        findViewById<Button>(R.id.btnTauState).setOnClickListener { queryTauState() }
        findViewById<Button>(R.id.btnSend).setOnClickListener { sendTx() }
        findViewById<Button>(R.id.btnSaveWallet).setOnClickListener { showSaveWalletDialog() }
        findViewById<Button>(R.id.btnDeleteWallet).setOnClickListener { deleteSelectedWallet() }


        setupWalletDropdown()
        loadWallets()
        setupRuleValidation()
        try {
            Bls.isAvailable()
        } catch (e: IllegalStateException) {
            tvResult.text = "Error: ${e.message}"
        }
    }

    private fun setupRuleValidation() {
        etRule.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                validateRuleSyntax(s.toString())
            }
        })
    }

    private fun setupTabs() {
        tabLayoutTx.addOnTabSelectedListener(object : TabLayout.OnTabSelectedListener {
            override fun onTabSelected(tab: TabLayout.Tab?) {
                updateTabVisibility(tab?.position ?: 0)
            }
            override fun onTabUnselected(tab: TabLayout.Tab?) {}
            override fun onTabReselected(tab: TabLayout.Tab?) {}
        })
        // Initialize
        updateTabVisibility(0)
    }

    private fun updateTabVisibility(position: Int) {
        layoutTransfer.visibility = if (position == 0) View.VISIBLE else View.GONE
        layoutRule.visibility = if (position == 1) View.VISIBLE else View.GONE
        layoutCustom.visibility = if (position == 2) View.VISIBLE else View.GONE
    }

    private fun setupWalletDropdown() {
        walletAdapter = ArrayAdapter(this, com.google.android.material.R.layout.mtrl_auto_complete_simple_item, wallets.keys.toMutableList())
        actWallets.setAdapter(walletAdapter)
        actWallets.onItemClickListener = AdapterView.OnItemClickListener { parent, _, position, _ ->
            val name = parent.getItemAtPosition(position) as String
            selectWallet(name)
        }
    }

    private fun loadWallets(preselect: String? = null) {
        val savedWallets = sharedPreferences.all
        wallets.clear()
        for ((key, value) in savedWallets) {
            wallets[key] = value as String
        }
        updateWalletDropdown()

        if (wallets.isEmpty()) {
            selectedWalletName = null
            actWallets.setText("", false)
            return
        }

        val desired = preselect
            ?: selectedWalletName?.takeIf { wallets.containsKey(it) }
            ?: wallets.keys.sorted().first()

        selectWallet(desired)
    }

    private fun updateWalletDropdown() {
        walletAdapter.clear()
        walletAdapter.addAll(wallets.keys.sorted())
        walletAdapter.notifyDataSetChanged()
    }

    private fun selectWallet(name: String) {
        selectedWalletName = name
        actWallets.setText(name, false)
        loadWallet(name)
    }

    private fun showSaveWalletDialog() {
        if (privateKeyBytes == null) {
            tvResult.text = "Generate a keypair before saving."
            return
        }

        val builder = AlertDialog.Builder(this)
        builder.setTitle("Save Wallet")
        val input = EditText(this)
        input.hint = "Enter wallet name"
        builder.setView(input)

        builder.setPositiveButton("Save") { dialog, _ ->
            val walletName = input.text.toString().trim()
            if (walletName.isNotEmpty()) {
                saveWallet(walletName)
            }
            dialog.dismiss()
        }
        builder.setNegativeButton("Cancel") { dialog, _ -> dialog.cancel() }
        builder.show()
    }

    private fun saveWallet(name: String) {
        val sk = privateKeyBytes ?: run {
            tvResult.text = "Error: No private key to save."
            return
        }
        if (sk.size != 32) {
            tvResult.text = "Error: Private key must be 32 bytes before saving."
            return
        }
        val skHex = bytesToHex(sk)
        with(sharedPreferences.edit()) {
            putString(name, skHex)
            apply()
        }
        loadWallets(preselect = name)
    }

    private fun loadWallet(name: String) {
        val skHex = wallets[name] ?: return
        val skBytes = try {
            hexToBytes(skHex)
        } catch (e: IllegalArgumentException) {
            tvResult.text = "Error loading wallet '$name': ${e.message}"
            return
        }

        if (skBytes.size != 32) {
            tvResult.text = "Error loading wallet '$name': Expected 32-byte private key, found ${skBytes.size} bytes. Please regenerate or re-import this wallet."
            return
        }

        try {
            val pkBytes = Bls.skToPk(skBytes)
            val normalizedSkHex = bytesToHex(skBytes)
            val pkHex = bytesToHex(pkBytes)

            privateKeyBytes = skBytes
            publicKeyHex = pkHex

            tvPrivKeyHex.text = normalizedSkHex
            tvPubKeyHex.text = pkHex
            tvBalance.text = "Balance: -"
            tvHistory.text = "History: -"
            tvResult.text = "Loaded wallet '$name'."
        } catch (e: Exception) {
            tvResult.text = "Error loading wallet '$name': ${e.message}"
        }
        queryAllAccounts()
    }
    
    private fun queryAllAccounts(verbose: Boolean = false) {
        val host = actHost.text.toString()
        val port = etPort.text.toString().toIntOrNull() ?: return
        thread {
            val resp = rpc("getallaccounts\r\n", host, port).trim()
            if (verbose) {
                 runOnUiThread { tvResult.text = "Fetch Peers Response:\n$resp" }
            }
            val accountsArray = envData(resp)?.optJSONArray("accounts")
            if (accountsArray != null) {
                try {
                    val jsonArray = accountsArray
                    val accounts = mutableListOf<String>()
                    for (i in 0 until jsonArray.length()) {
                        accounts.add(jsonArray.getString(i))
                    }
                    val myHeader = publicKeyHex
                    accounts.remove(myHeader) // remove self if present
                    
                    if (accounts.isNotEmpty()) {
                        runOnUiThread {
                            val adapter = ArrayAdapter(this, android.R.layout.simple_dropdown_item_1line, accounts)
                            actTo.setAdapter(adapter)
                            if (verbose) {
                                actTo.showDropDown()
                                tvResult.append("\n\nFound ${accounts.size} peers.")
                            }
                        }
                    } else if (verbose) {
                        runOnUiThread { tvResult.append("\n\nNo other peers found.") }
                    }
                } catch (e: Exception) {
                    if (verbose) {
                        runOnUiThread { tvResult.append("\n\nJSON Parse Error: ${e.message}") }
                    }
                }
            } else if (verbose) {
                 runOnUiThread { tvResult.append("\n\nError: Unexpected response format.") }
            }
        }
    }


    private fun deleteSelectedWallet() {
        val name = selectedWalletName
            ?: actWallets.text?.toString()?.trim()?.takeIf { it.isNotEmpty() }

        if (name == null || !wallets.containsKey(name)) {
            tvResult.text = "No wallet selected to delete."
            return
        }

        with(sharedPreferences.edit()) {
            remove(name)
            apply()
        }
        wallets.remove(name)
        updateWalletDropdown()

        // Clear keys if the deleted wallet was the active one
        if (wallets.isEmpty()) {
            privateKeyBytes = null
            publicKeyHex = null
            selectedWalletName = null
            actWallets.setText("", false)
            tvPrivKeyHex.text = "-"
            tvPubKeyHex.text = "-"
        } else {
            loadWallets()
        }
    }


    private fun setupHostDropdown() {
        val hosts = listOf("10.0.2.2", "testnet.tau.net", "127.0.0.1")
        val adapter = ArrayAdapter(this, android.R.layout.simple_dropdown_item_1line, hosts)
        actHost.setAdapter(adapter)
    }

    private fun setupRecipientValidation() {
        actTo.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                val input = s.toString().trim()
                if (input.isNotEmpty() && !isValidHexKey(input)) {
                    actTo.error = "Invalid format: Must be 96-char hex string (BLS PK)"
                } else {
                    actTo.error = null
                }
            }
        })
    }
    
    // Checks for 96 hex characters (BLS public key size)
    private fun isValidHexKey(hex: String): Boolean {
        return hex.length == 96 && hex.matches(Regex("^[0-9a-fA-F]+$"))
    }


    private fun validateRuleSyntax(rule: String) {
        if (rule.isBlank()) {
            tvRuleValidationStatus.text = ""
            isRuleValid = true
            return
        }
        val errors = mutableListOf<String>()

        // 1. Check for balanced parentheses, brackets, and braces
        val stack = ArrayDeque<Char>()
        val pairs = mapOf(')' to '(', ']' to '[', '}' to '{')
        for (char in rule) {
            when (char) {
                '(', '[', '{' -> stack.addLast(char)
                ')', ']', '}' -> {
                    if (stack.isEmpty() || stack.removeLast() != pairs[char]) {
                        errors.add("Mismatched closing bracket '$char'.")
                    }
                }
            }
        }
        if (stack.isNotEmpty()) {
            errors.add("Unclosed brackets: ${stack.joinToString(", ")}.")
        }

        // 2. Check for invalid characters
        val allowedChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_[]()='&|!<>+-*/%^: \t\n\r{}#?,."
        for (char in rule) {
            if (char !in allowedChars) {
                errors.add("Invalid character '$char'.")
            }
        }

        // 3. Basic operator checks
        val oneLinRule = rule.lines().joinToString(" ") { it.trim() }
        val tokens = oneLinRule.split("\\s+".toRegex()).filter { it.isNotEmpty() }
        if (tokens.isNotEmpty()) {
            val operators = setOf("&&", "||", "&", "|", "=", "->", "<-", "<->")
            if (operators.contains(tokens.first())) {
                errors.add("Rule cannot start with an operator: '${tokens.first()}'.")
            }
            if (operators.contains(tokens.last())) {
                errors.add("Rule cannot end with an operator: '${tokens.last()}'.")
            }
        }
        
        if (errors.isEmpty()) {
            tvRuleValidationStatus.text = "Valid syntax"
            tvRuleValidationStatus.setTextColor(getColor(R.color.tau_success))
            isRuleValid = true
        } else {
            val errorText = "Invalid Syntax:\n- ${errors.joinToString("\n- ")}"
            tvRuleValidationStatus.text = errorText
            tvRuleValidationStatus.setTextColor(getColor(R.color.tau_error))
            isRuleValid = false
        }
    }


    private fun generateKeypair() {
        try {
            val (sk, pk) = generateKeypairBytes()
            privateKeyBytes = sk
            val skHex = bytesToHex(sk)
            val pkHex = bytesToHex(pk)
            publicKeyHex = pkHex
            tvPrivKeyHex.text = skHex
            tvPubKeyHex.text = pkHex

            // Clear wallet selection to indicate this is a new, unsaved wallet
            selectedWalletName = null
            actWallets.setText("", false)
            tvBalance.text = "Balance: -"
            tvHistory.text = "History: -"
            tvResult.text = "Generated new keypair."
        } catch (e: Exception) {
            tvResult.text = "Error generating keypair: ${e.message}"
        }
    }

    private fun generateKeypairBytes(): Pair<ByteArray, ByteArray> {
        while (true) {
            val candidateSk = ByteArray(32)
            secureRandom.nextBytes(candidateSk)
            if (candidateSk.all { it == 0.toByte() }) {
                continue
            }
            try {
                val pk = Bls.skToPk(candidateSk)
                return candidateSk to pk
            } catch (_: IllegalArgumentException) {
                // Out-of-range secret key, try again.
            }
        }
    }

    private fun queryBalance() {
        val addr = publicKeyHex ?:  run {
            tvBalance.text = "No wallet loaded."
            return
        }
        val host = actHost.text.toString()
        val port = etPort.text.toString().toIntOrNull() ?: return
        thread {
            val resp = rpc("getbalance $addr\r\n", host, port)
            val data = envData(resp)
            runOnUiThread {
                tvBalance.text = if (data != null) "Balance: ${data.optString("balance", "0")}"
                                 else "Balance error: ${envError(resp)}"
            }
        }
    }

    private fun queryHistory() {
        val addr = publicKeyHex ?: run {
            tvHistory.text = "No wallet loaded."
            return
        }
        val host = actHost.text.toString()
        val port = etPort.text.toString().toIntOrNull() ?: return
        thread {
            val resp = rpc("history $addr\r\n", host, port)
            val data = envData(resp)
            val txArray = data?.optJSONArray("transactions")

            // Extract potential peers from history (heuristically) over the raw
            // envelope JSON — it still contains the 96-hex BLS public keys.
            val peers = mutableSetOf<String>()
            val regex = Regex("[0-9a-fA-F]{96}") // Match BLS public keys
            regex.findAll(resp).forEach { match ->
                 val key = match.value
                 if (key != addr) { // Don't include self
                     peers.add(key)
                 }
            }

            val historyText = when {
                txArray == null -> "History error: ${envError(resp)}"
                txArray.length() == 0 -> "History: (no transactions)"
                else -> "History (${txArray.length()} tx):\n${txArray.toString(2)}"
            }

            runOnUiThread {
                tvHistory.text = historyText
                if (peers.isNotEmpty()) {
                    val adapter = ArrayAdapter(this, android.R.layout.simple_dropdown_item_1line, peers.toList())
                    actTo.setAdapter(adapter)
                }
            }
        }
    }

    private fun queryTauState() {
        val host = actHost.text.toString()
        val port = etPort.text.toString().toIntOrNull() ?: return
        thread {
            val resp = rpc("gettaustate\r\n", host, port).trim()
            val data = envData(resp)
            runOnUiThread {
                if (data != null) {
                    val state = data.optString("rules_state", "").trim()
                    tvResult.text = if (state.isEmpty()) "Tau state: (empty)" else "Tau state loaded."
                    if (state.isNotEmpty()) etRule.setText(state)
                } else {
                    tvResult.text = "gettaustate error: ${envError(resp)}"
                }
            }
        }
    }

    private fun sendTx() {
        val sk = privateKeyBytes ?: run {
            tvResult.text = "Error: Private key not generated or wallet not loaded."
            return
        }
        if (sk.size != 32) {
            tvResult.text = "Error: Private key must be 32 bytes. Please regenerate or reload your wallet."
            return
        }
        val senderPk = publicKeyHex ?: run {
            runOnUiThread { tvResult.text = "Error: Public key not generated or wallet not loaded." }
            return
        }

        val ruleInput = etRule.text.toString()
        if (ruleInput.isNotEmpty() && !isRuleValid) {
            runOnUiThread { tvResult.text = "Error: Rule syntax is invalid. Please fix the errors before sending." }
            return
        }



        val rule = ruleInput.lines().joinToString(" ") { it.trim() }
        // cbRandomRule logic removed, rule is now fully user controlled via etRule
        
        val to = actTo.text.toString().trim()
        val amountStr = etAmount.text.toString().trim()
        val host = actHost.text.toString()
        val port = etPort.text.toString().toIntOrNull() ?: return

        val operations = mutableMapOf<String, Any>()

        // Determine active tab
        val selectedTabPos = tabLayoutTx.selectedTabPosition
        
        // Logic: Only process inputs from the visible tab? 
        // OR process all valid inputs? 
        // Web wallet processes all valid inputs. But typical UI implies only visible.
        // Let's stick to visible for clarity, or loosely coupled.
        // We'll process ALL present fields because user might switch tabs to "add" more ops.
        // BUT for Transfer amount, if tab is invalid/hidden, maybe ignore?
        // Actually, let's keep it simple: Read all fields. If empty, ignore.
        
        if (rule.isNotEmpty()) {
            operations["0"] = rule
        }

        val customOpsInput = etCustomOps.text.toString()
        if (customOpsInput.isNotEmpty()) {
            val lines = customOpsInput.lines()
            for (line in lines) {
                if (line.isBlank()) continue
                val parts = line.split(":", limit = 2)
                if (parts.size != 2) {
                     runOnUiThread { tvResult.text = "Error: Invalid custom op format '$line'. Use Key:Value" }
                     return
                }
                val keyStr = parts[0].trim()
                val valStr = parts[1].trim()
                
                val kInt = keyStr.toIntOrNull()
                if (kInt == null) {
                    runOnUiThread { tvResult.text = "Error: Custom op key '$keyStr' must be an integer." }
                    return
                }
                if (kInt < 13) {
                    runOnUiThread { tvResult.text = "Error: Custom op key '$keyStr' is reserved (must be >= 13; streams 0-12 are reserved, i12 is the sender pubkey)." }
                    return
                }
                operations[keyStr] = valStr
            }
        }
        
        // Transfer Logic
        // In Web Wallet, we require amount if no Rule.
        // In Android, similar logic.
        // If Transfer tab is active, strict check on Amount?
        // Let's follow Web Wallet logic: "If rule/custom present, amount is optional (unless entered)".
        
        val hasOtherOps = operations.isNotEmpty()
        
        if (to.isNotEmpty()) {
             // If amount is specified, use it.
             // If not specified, and we have other ops, maybe amount 0?
             // But valid integer parsing handles standard cases.
             if (amountStr.isNotEmpty()) {
                 val amount = amountStr.toLongOrNull()
                 if (amount == null || amount < 0) {
                     runOnUiThread { tvResult.text = "Error: Invalid amount." }
                     return
                 }
                 if (amount > MAX_TRANSFER_AMOUNT) {
                     runOnUiThread { tvResult.text = "Error: Amount exceeds max ($MAX_TRANSFER_AMOUNT)." }
                     return
                 }
                 val transfer = listOf(listOf(senderPk, to, amount.toString()))
                 operations["1"] = transfer
             } else if (!hasOtherOps) {
                 // No amount, no other ops -> Error
                 runOnUiThread { tvResult.text = "Error: Amount required." }
                 return
             }
        } else if (!hasOtherOps) {
             // No To, no other ops
             runOnUiThread { tvResult.text = "Error: Recipient or Rule/Custom Op required." }
             return
        }

        // Fee limit: max fee the sender will pay. The chain charges the actual
        // fee (sum of o9 consensus + o8 custom over eval steps) and rejects the
        // tx if it exceeds this cap. Default 10 matches the genesis base fee.
        val feeStr = etFeeLimit.text.toString().trim().ifEmpty { "10" }
        val feeLimit = feeStr.toLongOrNull()
        if (feeLimit == null || feeLimit < 0) {
            runOnUiThread { tvResult.text = "Error: Fee limit must be a non-negative integer." }
            return
        }

        thread {
            val seqLine = rpc("getsequence $senderPk\r\n", host, port).trim()
            val seqData = envData(seqLine)
            val seq = if (seqData != null) {
                seqData.optInt("sequence_number", 0)
            } else {
                // Fallback: derive from history length if getsequence failed.
                val histTx = envData(rpc("history $senderPk\r\n", host, port))?.optJSONArray("transactions")
                histTx?.length() ?: 0
            }

            // getsequence carries the tip, which is the height expire_at_height
            // counts from. Without it the transaction cannot be built: a node
            // refuses one that does not say when it expires.
            val tipHeight = seqData?.optInt("tip_height", -1) ?: -1
            if (tipHeight < 0) {
                runOnUiThread {
                    tvResult.text = "Error: node did not report the chain height; cannot send."
                }
                return@thread
            }

            val genesisHash = networkGenesisHash(host, port)
            if (genesisHash == null) {
                runOnUiThread {
                    tvResult.text = "Error: node gave no genesis hash (getnetwork); cannot sign."
                }
                return@thread
            }

            val expiry = (System.currentTimeMillis() / 1000L + 3600).toInt()
            val payloadNoSig = mapOf(
                "tx_type" to "user_tx",
                "sender_pubkey" to senderPk,
                "sequence_number" to seq,
                "expiration_time" to expiry,
                "expire_at_height" to tipHeight + DEFAULT_EXPIRY_BLOCKS,
                "operations" to operations,
                "fee_limit" to feeLimit.toString()
            )
            val signingJson = canonicalJson(payloadNoSig)
            val msgHash = sha256(txSigningPreimage(signingJson, genesisHash))
            val sig = try {
                Bls.sign(sk, msgHash)
            } catch (e: Exception) {
                runOnUiThread { tvResult.text = "Error signing transaction: ${e.message}" }
                return@thread
            }
            val sigHex = bytesToHex(sig)

            val payload = payloadNoSig + mapOf("signature" to sigHex)
            val blob = compactJson(payload)
            val cmd = "sendtx '$blob'\r\n"
            val resp = rpc(cmd, host, port)
            val data = envData(resp)
            val err = if (data == null) envErrorObj(resp) else null
            runOnUiThread {
                if (data != null) {
                    val txHash = data.optString("tx_hash", "")
                    val msg = data.optString("message", "Transaction queued.")
                    tvResult.text = if (txHash.isNotEmpty()) "$msg\ntx: $txHash" else msg
                } else {
                    val code = err?.optString("code") ?: ""
                    val details = err?.optJSONObject("details")
                    // Reactive fee auto-estimate: the chain returns the computed
                    // required fee on rejection. Prefill the field so the user can
                    // resend at the correct cap (no dry-run RPC exists).
                    if (code == "FEE_LIMIT_TOO_LOW" && details != null && details.has("required_fee")) {
                        val required = details.optLong("required_fee")
                        etFeeLimit.setText(required.toString())
                        tvResult.text = "Fee limit too low. Updated fee limit to required $required. Review and resend."
                    } else {
                        tvResult.text = "Transaction failed: ${err?.optString("message") ?: resp.trim()}"
                    }
                }
            }
        }
    }

    // Blockchain command responses use the standard JSON envelope:
    //   {"status":"ok","command":"<name>","data":{...}}
    //   {"status":"error","command":"<name>","error":{"code","message"}}
    private fun envData(resp: String): JSONObject? {
        return try {
            val env = JSONObject(resp.trim())
            if (env.optString("status") == "ok") env.optJSONObject("data") else null
        } catch (e: Exception) {
            null
        }
    }

    private fun envError(resp: String): String {
        return try {
            val env = JSONObject(resp.trim())
            env.optJSONObject("error")?.optString("message") ?: "Request failed."
        } catch (e: Exception) {
            resp.trim()
        }
    }

    // Full error object: {"code","message","details"?}. Null on parse failure.
    private fun envErrorObj(resp: String): JSONObject? {
        return try {
            JSONObject(resp.trim()).optJSONObject("error")
        } catch (e: Exception) {
            null
        }
    }

    private fun rpc(cmd: String, host: String, port: Int): String {
        return try {
            Socket(host, port).use { socket ->
                val out = PrintWriter(socket.getOutputStream(), true)
                val reader = BufferedReader(InputStreamReader(socket.getInputStream()))
                out.print(cmd)
                out.flush()
                val buf = CharArray(65536)
                val n = reader.read(buf)
                if (n > 0) String(buf, 0, n) else ""
            }
        } catch (e: Exception) {
            "ERROR: ${e.message}"
        }
    }

    // The genesis hash that the node signs against, or null when getnetwork
    // gives none.
    // Asked on each send: the app opens a new socket for each command.
    private fun networkGenesisHash(host: String, port: Int): ByteArray? {
        val data = envData(rpc("getnetwork\r\n", host, port)) ?: return null
        val hex = data.optString("genesis_hash", "")
        if (data.optString("signature_version") != TX_SIGNATURE_VERSION) return null
        if (!Regex("^[0-9a-f]{64}$").matches(hex)) return null
        return hexToBytes(hex)
    }

    // The preimage of consensus/tx_signing.py signing_message_bytes:
    // "TAU_TX_V1" 0x00 | genesis hash (32 bytes) | canonical JSON of the
    // signed fields.
    private fun txSigningPreimage(signingJson: String, genesisHash: ByteArray): ByteArray {
        require(genesisHash.size == 32) { "genesis hash must be 32 bytes" }
        return TX_SIGNATURE_VERSION.toByteArray(Charsets.US_ASCII) + byteArrayOf(0) +
            genesisHash + signingJson.toByteArray(Charsets.UTF_8)
    }

    private fun canonicalJson(map: Map<String, Any?>): String {
        // Produce JSON with sorted keys and compact separators
        val keys = map.keys.sorted()
        val parts = keys.map { key ->
            val value = map[key]
            "\"$key\":${toJson(value, sorted = true)}"
        }
        return "{${parts.joinToString(",")}}"
    }

    private fun compactJson(map: Map<String, Any?>): String {
        return toJson(map, sorted = false)
    }

    private fun toJson(value: Any?, sorted: Boolean): String {
        return when (value) {
            null -> "null"
            is String -> {
                val sb = StringBuilder("\"")
                for (c in value) {
                    when (c) {
                        '\\' -> sb.append("\\\\")
                        '"' -> sb.append("\\\"")
                        '\n' -> sb.append("\\n")
                        '\r' -> sb.append("\\r")
                        '\t' -> sb.append("\\t")
                        '\b' -> sb.append("\\b")
                        '\u000C' -> sb.append("\\f")
                        // json.dumps escapes every unit outside 0x20..0x7E, and the signature covers its bytes.
                        else -> if (c.code < 0x20 || c.code > 0x7E) {
                            sb.append(String.format("\\u%04x", c.code))
                        } else {
                            sb.append(c)
                        }
                    }
                }
                sb.append("\"")
                sb.toString()
            }
            is Number, is Boolean -> value.toString()
            is Map<*, *> -> {
                val entries = if (sorted) value.keys.map { it as String }.sorted() else value.keys.map { it as String }
                val parts = entries.map { k ->
                    val v = value[k]
                    "\"$k\":${toJson(v, sorted)}"
                }
                "{${parts.joinToString(",")}}"
            }
            is List<*> -> {
                val parts = value.map { toJson(it, sorted) }
                "[${parts.joinToString(",")}]"
            }
            else -> "\"$value\""
        }
    }

    private fun bytesToHex(bytes: ByteArray): String {
        return bytes.joinToString("") { String.format("%02x", it) }
    }

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim()
        if (clean.isEmpty()) {
            return ByteArray(0)
        }
        if (clean.length % 2 != 0) {
            throw IllegalArgumentException("Hex string must contain an even number of characters.")
        }
        val result = ByteArray(clean.length / 2)
        var i = 0
        while (i < clean.length) {
            val byteValue = try {
                clean.substring(i, i + 2).toInt(16)
            } catch (e: NumberFormatException) {
                throw IllegalArgumentException("Hex string contains invalid characters.", e)
            }
            result[i / 2] = byteValue.toByte()
            i += 2
        }
        return result
    }

    private fun sha256(input: ByteArray): ByteArray {
        val md = java.security.MessageDigest.getInstance("SHA-256")
        return md.digest(input)
    }
    private fun generateRandomTauRule(): String {
        // Streams 0..11 are protocol-reserved (see tau_defs.RESERVED_STREAMS):
        // i1 = amount (bv[24]); i2 = balance (MOCKED to 0 at apply — rule text
        // reading i2 is hard-rejected at admission); i3/i4 = from/to pubkeys
        // (bv[384], real at admission and apply); i5 = timestamp; i12 = sender
        // pubkey; o0..o11 are consensus/policy/fee outputs (o5 = user policy,
        // consensus-enforced). Demo rules read only i1 and write FREE outputs
        // (>= o12), or they would be rejected / clash with per-stream bv typing.
        val outA = 12 + secureRandom.nextInt(10)   // o12..o21
        val outB = 12 + secureRandom.nextInt(10)
        val inA = 1                                // only i1 (amount) is rule-readable
        val inB = 1
        val sh1 = 1 + secureRandom.nextInt(7)
        val sh2 = 1 + secureRandom.nextInt(7)
        val bit = secureRandom.nextInt(2)
        fun hx(n: Int) = "{ #x" + n.toString(16).padStart(2, '0') + " }:bv[24]"
        val key1 = "#x" + "11".repeat(48)  // placeholder 384-bit pubkeys
        val key2 = "#x" + "22".repeat(48)

        val templates = listOf(
            // Constant flag into an unused output (sanity test).
            "always (o$outA[t] = ${hx(bit)}).",
            // Threshold gate over the amount input.
            "always ( ((i$inA[t]:bv[24] + i$inB[t]:bv[24]) >= ${hx(0x80)} && o$outA[t] = ${hx(1)}) || ((i$inA[t]:bv[24] + i$inB[t]:bv[24]) < ${hx(0x80)} && o$outA[t] = ${hx(0)}) ).",
            // Feature extraction via bit shifts.
            "always ( o$outA[t]:bv[24] = (i$inA[t]:bv[24] >> ${hx(sh1)}) + (i$inB[t]:bv[24] << ${hx(sh2)}) ).",
            // Recipient whitelist (o5 user policy, consensus-enforced). Scope on
            // your sender key (i12); allow only an approved recipient (i4); block
            // all others. EDIT the keys: first ($key1) = your pubkey, second
            // ($key2) = the allowed recipient. (No '#' comment in the rule text:
            // the rule is flattened to one line before sending.)
            "always ((i12[t]:bv[384] = { $key1 }:bv[384]) -> ((i4[t]:bv[384] = { $key2 }:bv[384]) ? o5[t]:bv[24] = ${hx(1)} : o5[t]:bv[24] = ${hx(0)}))."
        )
        return templates[secureRandom.nextInt(templates.size)]
    }
}

