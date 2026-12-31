
package com.thehope.ofgiff

import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.*
import java.util.concurrent.Executors

class MainActivity : Activity() {

    private val device by lazy { DeviceIdentity() }
    private val issuer by lazy { IssuerIdentity() }
    private val worker = Executors.newSingleThreadExecutor()

    private val prefs by lazy {
        getSharedPreferences("ofg_iff_settings", MODE_PRIVATE)
    }

    private var pendingBytes: ByteArray? = null
    private var pendingName = "OFG-IFF-output"

    private val requestOpenEncrypt = 101
    private val requestOpenDecrypt = 102
    private val requestCreateOutput = 103

    private lateinit var status: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        buildHome()
    }

    private fun buildHome() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(24, 28, 24, 24)
            setBackgroundColor(0xFFF3F5F9.toInt())
        }

        val scroll = ScrollView(this)
        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }

        body.addView(label("OFG-IFF", 30, true))
        body.addView(label("OFFLINE FILE GUARD", 13, false))
        body.addView(label("IFF 文件加密与设备授权", 20, true, 24))

        status = label("正在初始化设备身份…", 14, false, 12)
        body.addView(status)

        addButton(body, "我的设备 / 导出设备公钥") {
            showDeviceIdentity()
        }

        addButton(body, "加密 IFF 文件") {
            chooseFile(requestOpenEncrypt, "*/*")
        }

        addButton(body, "解密 OFG 文件") {
            chooseFile(requestOpenDecrypt, "*/*")
        }

        addButton(body, "发行方身份 / 导出公钥") {
            showIssuerIdentity()
        }

        addButton(body, "设置可信发行方公钥") {
            showTrustedIssuerDialog()
        }

        body.addView(label("使用说明", 18, true, 24))

        body.addView(label(
            "1. 在接收设备上导出设备公钥和指纹。\n" +
            "2. 在发行设备上选择 IFF，并添加接收设备公钥与指纹。\n" +
            "3. 将生成的 OFG 文件和发行方公钥交给接收设备。\n" +
            "4. 接收设备先设置可信发行方公钥，再选择 OFG 文件解密。",
            14,
            false
        ))

        body.addView(label(
            "注意：请通过可信渠道核对公钥指纹。离线授权不能即时远程撤销。解密后的 IFF 仍可能被复制。",
            13,
            false,
            20
        ))

        scroll.addView(body)

        root.addView(
            scroll,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        )

        setContentView(root)

        try {
            val fp = device.getFingerprint()
            status.text = "设备身份已就绪\n指纹：${fp.take(20)}…"
        } catch (e: Exception) {
            status.text = "设备密钥初始化失败：${e.message}"
        }
    }

    private fun label(
        value: String,
        size: Int,
        bold: Boolean,
        top: Int = 8
    ): TextView {
        return TextView(this).apply {
            text = value
            textSize = size.toFloat()
            setTextColor(0xFF20242B.toInt())
            if (bold) setTypeface(null, android.graphics.Typeface.BOLD)
            setPadding(0, top, 0, 8)
        }
    }

    private fun addButton(
        parent: LinearLayout,
        title: String,
        action: () -> Unit
    ) {
        val button = Button(this).apply {
            text = title
            isAllCaps = false
            setOnClickListener { action() }
        }

        parent.addView(
            button,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = 8
                bottomMargin = 4
            }
        )
    }

    private fun showDeviceIdentity() {
        try {
            val publicKey = device.exportPublicKey()
            val fingerprint = device.getFingerprint()

            showTextDialog(
                "本机设备身份",
                "设备指纹：\n$fingerprint\n\n设备公钥：\n$publicKey",
                publicKey
            )
        } catch (e: Exception) {
            showError(e)
        }
    }

    private fun showIssuerIdentity() {
        try {
            val publicKey = issuer.exportPublicKey()
            val fingerprint = issuer.getFingerprint()

            showTextDialog(
                "发行方身份",
                "发行方指纹：\n$fingerprint\n\n" +
                    "发行方公钥：\n$publicKey\n\n" +
                    "请将公钥通过可信渠道交给接收设备。",
                publicKey
            )
        } catch (e: Exception) {
            showError(e)
        }
    }

    private fun showTextDialog(
        title: String,
        message: String,
        copyText: String
    ) {
        AlertDialog.Builder(this)
            .setTitle(title)
            .setMessage(message)
            .setPositiveButton("复制公钥") { _, _ ->
                val clipboard =
                    getSystemService(CLIPBOARD_SERVICE) as ClipboardManager

                clipboard.setPrimaryClip(
                    ClipData.newPlainText("OFG-IFF public key", copyText)
                )

                toast("公钥已复制")
            }
            .setNegativeButton("关闭", null)
            .show()
    }

    private fun showTrustedIssuerDialog() {
        val keyInput = EditText(this).apply {
            hint = "粘贴 OFG-ISSUER-1: 开头的发行方公钥"
            minLines = 3
            gravity = Gravity.TOP
            setText(prefs.getString("trusted_issuer_key", ""))
        }
        val fingerprintInput = EditText(this).apply {
            hint = "通过可信渠道取得的 64 位发行方 SHA-256 指纹"
        }
        val fields = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(24, 8, 24, 8)
            addView(keyInput)
            addView(fingerprintInput)
        }

        AlertDialog.Builder(this)
            .setTitle("设置可信发行方公钥")
            .setMessage("必须将计算出的指纹与发行方通过独立可信渠道提供的指纹逐字核对。")
            .setView(fields)
            .setPositiveButton("验证并保存") { _, _ ->
                try {
                    val text = keyInput.text.toString().trim()
                    val expectedFingerprint =
                        fingerprintInput.text.toString().trim()

                    require(expectedFingerprint.matches(Regex("[0-9A-Fa-f]{64}"))) {
                        "发行方指纹必须是 64 位十六进制字符"
                    }

                    val key = IssuerIdentity.decodePublicKey(text)
                    val actualFingerprint = IssuerIdentity.fingerprint(key)

                    require(actualFingerprint.equals(expectedFingerprint, ignoreCase = true)) {
                        "发行方公钥与可信指纹不匹配，未保存"
                    }

                    prefs.edit()
                        .putString("trusted_issuer_key", text)
                        .apply()

                    toast("发行方公钥已验证并保存")
                } catch (e: Exception) {
                    showError(e)
                }
            }
            .setNegativeButton("取消", null)
            .show()
    }

    private fun chooseFile(request: Int, mime: String) {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = mime
        }

        startActivityForResult(intent, request)
    }

    @Deprecated("Using activity result callback for broad Android compatibility")
    override fun onActivityResult(
        requestCode: Int,
        resultCode:
        Int,
        data: Intent?
    ) {
        super.onActivityResult(requestCode, resultCode, data)

        if (resultCode != RESULT_OK) {
            if (requestCode == requestCreateOutput) {
                clearPendingOutput()
            }
            return
        }

        val uri = data?.data
        if (uri == null) {
            if (requestCode == requestCreateOutput) {
                clearPendingOutput()
            }
            return
        }

        when (requestCode) {
            requestOpenEncrypt -> askRecipient(uri)
            requestOpenDecrypt -> decryptSelected(uri)
            requestCreateOutput -> savePendingOutput(uri)
        }
    }

    private fun askRecipient(uri: Uri) {
        val recipientFields =
            mutableListOf<Pair<EditText, EditText>>()

        val fieldsContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(24, 8, 24, 8)
        }

        val scroll = ScrollView(this).apply {
            addView(fieldsContainer)
        }

        fun addRecipientFields() {
            if (recipientFields.size >= OFGFileFormat.MAX_RECIPIENTS) {
                toast("单个文件最多授权 64 台设备")
                return
            }

            val number = recipientFields.size + 1

            val keyInput = EditText(this).apply {
                hint = "设备 $number 公钥（OFG-DEVICE-1: 开头）"
                minLines = 2
                gravity = Gravity.TOP
            }

            val fingerprintInput = EditText(this).apply {
                hint = "设备 $number 的 64 位 SHA-256 指纹"
            }

            fieldsContainer.addView(
                label("接收设备 $number", 16, true, 12)
            )

            fieldsContainer.addView(keyInput)
            fieldsContainer.addView(fingerprintInput)

            recipientFields.add(keyInput to fingerprintInput)
        }

        addRecipientFields()

        fieldsContainer.addView(Button(this).apply {
            text = "＋ 添加另一台设备"
            isAllCaps = false
            setOnClickListener {
                addRecipientFields()
            }
        })

        val dialog = AlertDialog.Builder(this)
            .setTitle("添加接收设备")
            .setMessage(
                "可添加 1 到 ${OFGFileFormat.MAX_RECIPIENTS} 台设备。"
            )
            .setView(scroll)
            .setPositiveButton("开始加密", null)
            .setNegativeButton("取消", null)
            .create()

        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                .setOnClickListener {
                    try {
                        val recipients =
                            recipientFields.mapIndexed { index, fields ->

                                val key =
                                    fields.first.text.toString().trim()

                                val fingerprint =
                                    fields.second.text.toString().trim()

                                require(key.isNotBlank()) {
                                    "请填写第 ${index + 1} 台设备的公钥"
                                }

                                require(
                                    fingerprint.matches(
                                        Regex("[0-9A-Fa-f]{64}")
                                    )
                                ) {
                                    "第 ${index + 1} 台设备的指纹必须是 64 位十六进制字符"
                                }

                                val decodedKey =
                                    DeviceIdentity.decodePublicKey(key)

                                val actualFingerprint =
                                    DeviceIdentity.fingerprint(decodedKey)

                                require(
                                    actualFingerprint.equals(
                                        fingerprint,
                                        ignoreCase = true
                                    )
                                ) {
                                    "第 ${index + 1} 台设备的公钥与指纹不匹配"
                                }

                                key to fingerprint
                            }

                        dialog.dismiss()

                        runCrypto("正在读取并加密文件…") {
                            val source = readLimited(
                                uri,
                                OFGFileFormat.MAX_PAYLOAD_BYTES
                            )

                            try {
                                val result = OFGEnvelope.create(
                                    source,
                                    recipients,
                                    issuer
                                )

                                pendingBytes = result
                                pendingName = "encrypted.ofg"

                                runOnUiThread {
                                    createOutputFile()
                                }
                            } finally {
                                source.fill(0)
                            }
                        }
                    } catch (e: Exception) {
                        showError(e)
                    }
                }
        }

        dialog.show()
    }

    private fun decryptSelected(uri: Uri) {
        val trustedText =
            prefs.getString("trusted_issuer_key", null)

        if (trustedText.isNullOrBlank()) {
            AlertDialog.Builder(this)
                .setTitle("尚未设置可信发行方")
                .setMessage("请先导入并核对发行方公钥。")
                .setPositiveButton("现在设置") { _, _ ->
                    showTrustedIssuerDialog()
                }
                .setNegativeButton("取消", null)
                .show()

            return
        }

        runCrypto("正在验证签名和设备授权…") {
            val fileBytes = readLimited(
                uri,
                OFGFileFormat.MAX_CONTAINER_BYTES
            )

            try {
                val trustedKey =
                    IssuerIdentity.decodePublicKey(trustedText)

                val plain = OFGEnvelope.decrypt(
                    fileBytes,
                    trustedKey,
                    device
                )

                pendingBytes = plain
                pendingName = "decrypted.iff"

                runOnUiThread {
                    createOutputFile()
                }
            } finally {
                fileBytes.fill(0)
            }
        }
    }

    private fun createOutputFile() {
        if (pendingBytes == null) return

        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/octet-stream"
            putExtra(Intent.EXTRA_TITLE, pendingName)
        }

        startActivityForResult(intent, requestCreateOutput)
    }

    private fun savePendingOutput(uri: Uri) {
        val bytes = pendingBytes ?: return

        runCrypto("正在保存文件…") {
            try {
                contentResolver.openOutputStream(uri)?.use {
                    it.write(bytes)
                    it.flush()
                } ?: throw IllegalStateException("无法创建输出文件")

                clearPendingOutput()

                runOnUiThread {
                    toast("文件保存成功")
                    status.text = "操作完成"
                }
            } catch (e: Exception) {
                clearPendingOutput()
                throw e
            }
        }
    }

    private fun clearPendingOutput() {
        pendingBytes?.fill(0)
        pendingBytes = null
    }

    private fun readLimited(
        uri: Uri,
        maximum: Int
    ): ByteArray {
        val output = java.io.ByteArrayOutputStream()

        contentResolver.openInputStream(uri)?.use { input ->
            val buffer = ByteArray(64 * 1024)

            try {
                var total = 0

                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break

                    total += count

                    require(total <= maximum) {
                        "文件超过当前版本支持的大小限制"
                    }

                    output.write(buffer, 0, count)
                }
            } finally {
                buffer.fill(0)
            }
        } ?: throw IllegalStateException("无法读取所选文件")

        return output.toByteArray()
    }

    private fun runCrypto(
        message: String,
        task: () -> Unit
    ) {
        runOnUiThread {
            status.text = message
        }

        worker.execute {
            try {
                task()
            } catch (e: Exception) {
                runOnUiThread {
                    status.text = "操作失败"
                    showError(e)
                }
            }
        }
    }

    private fun showError(error: Exception) {
        AlertDialog.Builder(this)
            .setTitle("操作失败")
            .setMessage(
                error.message ?: error.javaClass.simpleName
            )
            .setPositiveButton("确定", null)
            .show()
    }

    private fun toast(message: String) {
        Toast.makeText(
            this,
            message,
            Toast.LENGTH_LONG
        ).show()
    }

    override fun onDestroy() {
        worker.shutdown()
        clearPendingOutput()
        super.onDestroy()
    }
}
