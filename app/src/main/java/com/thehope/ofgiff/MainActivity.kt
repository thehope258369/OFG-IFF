
package com.thehope.ofgiff

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.ClipData
import android.content.ClipboardManager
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

        body.addView(label(
            "使用说明",
            18,
            true,
            24
        ))

        body.addView(label(
            "1. 在接收设备上导出设备公钥和指纹。\n" +
            "2. 在发行设备上选择 IFF，并填写接收设备公钥与指纹。\n" +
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
                "设备指纹：\n$fingerprint\n\n" +
                "设备公钥：\n$publicKey",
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
        val input = EditText(this).apply {
            hint = "粘贴 OFG-ISSUER-1: 开头的发行方公钥"
            minLines = 3
            gravity = Gravity.TOP
            setText(prefs.getString("trusted_issuer_key", ""))
        }

        AlertDialog.Builder(this)
            .setTitle("设置可信发行方公钥")
            .setMessage(
                "请核对发行方公钥指纹后再保存。" +
                "不要直接信任来源不明的公钥。"
            )
            .setView(input)
            .setPositiveButton("验证并保存") { _, _ ->
                try {
                    val text = input.text.toString().trim()
                    val key = IssuerIdentity.decodePublicKey(text)
                    val fingerprint = IssuerIdentity.fingerprint(key)

                    prefs.edit()
                        .putString("trusted_issuer_key", text)
                        .apply()

                    toast("已保存发行方指纹：${fingerprint.take(20)}…")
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
        resultCode: Int,
        data: Intent?
    ) {
        super.onActivityResult(requestCode, resultCode, data)

        if (resultCode != RESULT_OK) return
        val uri = data?.data ?: return

        when (requestCode) {
            requestOpenEncrypt -> askRecipient(uri)
            requestOpenDecrypt -> decryptSelected(uri)
            requestCreateOutput -> savePendingOutput(uri)
        }
    }

    private fun askRecipient(uri: Uri) {
        val keyInput = EditText(this).apply {
            hint = "OFG-DEVICE-1: 设备公钥"
            minLines = 3
            gravity = Gravity.TOP
        }

        val fingerprintInput = EditText(this).apply {
            hint = "64 位 SHA-256 设备指纹"
        }

        val panel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(24, 8, 24, 8)
            addView(keyInput)
            addView(fingerprintInput)
        }

        AlertDialog.Builder(this)
            .setTitle("添加接收设备")
            .setMessage("填写接收设备导出的公钥和指纹。")
            .setView(panel)
            .setPositiveButton("开始加密") { _, _ ->
                val key = keyInput.text.toString().trim()
                val fingerprint = fingerprintInput.text.toString().trim()

                runCrypto("正在读取并加密文件…") {
                    val source = readLimited(
                        uri,
                        OFGFileFormat.MAX_PAYLOAD_BYTES
                    )

                    val result = OFGEnvelope.create(
                        source,
                        listOf(key to fingerprint),
                        issuer
                    )

                    source.fill(0)
                    pendingBytes = result
                    pendingName = "encrypted.ofg"

                    runOnUiThread {
                        createOutputFile()
                    }
                }
            }
            .setNegativeButton("取消", null)
            .show()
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

            val trustedKey =
                IssuerIdentity.decodePublicKey(trustedText)

            val plain = OFGEnvelope.decrypt(
                fileBytes,
                trustedKey,
                device
            )

            fileBytes.fill(0)
            pendingBytes = plain
            pendingName = "decrypted.iff"

            runOnUiThread {
                createOutputFile()
            }
        }
    }

    private fun createOutputFile() {
        val bytes = pendingBytes ?: return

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
            contentResolver.openOutputStream(uri)?.use {
                it.write(bytes)
                it.flush()
            } ?: throw IllegalStateException("无法创建输出文件")

            bytes.fill(0)
            pendingBytes = null

            runOnUiThread {
                toast("文件保存成功")
                status.text = "操作完成"
            }
        }
    }

    private fun readLimited(uri: Uri, maximum: Int): ByteArray {
        val output = java.io.ByteArrayOutputStream()

        contentResolver.openInputStream(uri)?.use { input ->
            val buffer = ByteArray(64 * 1024)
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

            buffer.fill(0)
        } ?: throw IllegalStateException("无法读取所选文件")

        return output.toByteArray()
    }

    private fun runCrypto(
        message: String,
        task: () -> Unit
    ) {
        status.text = message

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
            .setMessage(error.message ?: error.javaClass.simpleName)
            .setPositiveButton("确定", null)
            .show()
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show()
    }

    override fun onDestroy() {
        worker.shutdown()
        pendingBytes?.fill(0)
        pendingBytes = null
        super.onDestroy()
    }
}