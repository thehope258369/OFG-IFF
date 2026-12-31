package com.thehope.ofgiff

import android.app.Activity
import android.os.Bundle
import android.graphics.Typeface
import android.view.Gravity
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

class MainActivity : Activity() {

    private val textColor = 0xFF202124.toInt()
    private val secondaryColor = 0xFF666666.toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(24, 32, 24, 24)
            setBackgroundColor(0xFFF5F6FA.toInt())
        }

        val scrollView = ScrollView(this)
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }

        content.addView(makeText("OFG-IFF", 32, true, textColor))
        content.addView(makeText(
            "Offline File Guard",
            16,
            false,
            secondaryColor
        ))

        content.addView(makeText(
            "IFF 文件安全管理工具",
            22,
            true,
            textColor,
            32
        ))

        addSection(content, "项目状态", "Android 应用初始化中")
        addSection(content, "文件加密", "开发中，尚未开放")
        addSection(content, "设备授权", "开发中，尚未开放")
        addSection(content, "离线解密", "开发中，尚未开放")

        content.addView(makeText(
            "安全提示",
            18,
            true,
            textColor,
            28
        ))

        content.addView(makeText(
            "正式启用前，需要完成加密、授权签名、设备密钥保护及安全测试。",
            15,
            false,
            secondaryColor
        ))

        content.addView(makeText(
            "OFG-IFF  •  Version 1.0.0",
            13,
            false,
            secondaryColor,
            36
        ))

        scrollView.addView(content)
        root.addView(
            scrollView,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.MATCH_PARENT
            )
        )

        setContentView(root)
    }

    private fun addSection(
        parent: LinearLayout,
        title: String,
        status: String
    ) {
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(18, 16, 18, 16)
            setBackgroundColor(0xFFFFFFFF.toInt())
        }

        card.addView(makeText(title, 18, true, textColor))
        card.addView(makeText(status, 14, false, secondaryColor, 8))

        val params = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply {
            bottomMargin = 12
            topMargin = 8
        }

        parent.addView(card, params)
    }

    private fun makeText(
        value: String,
        size: Int,
        bold: Boolean,
        color: Int,
        topMargin: Int = 8
    ): TextView {
        return TextView(this).apply {
            text = value
            textSize = size.toFloat()
            setTextColor(color)
            gravity = Gravity.START

            if (bold) {
                typeface = Typeface.DEFAULT_BOLD
            }

            val params = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
            params.topMargin = topMargin
            layoutParams = params
        }
    }
}
