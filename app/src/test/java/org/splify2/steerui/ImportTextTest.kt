package org.splify2.steerui

import java.util.Base64
import org.junit.Assert.*
import org.junit.Test

class ImportTextTest {
    // The local JVM has no Android JNI library. Stand in only for the two
    // offline inspections and check exactly what each one receives.
    private fun unexpected(text: String): Nothing = error("Unexpected importer")

    @Test fun nodeSchemesListsAndBase64GoIntactToLinks() {
        val links = listOf(
            "vless://00000000-0000-0000-0000-000000000001@h.example:443#Москва",
            "ss://aes-256-gcm:secret@h.example:8388", "hy2://password@h.example:443",
            "hysteria2://password@h.example:443", "trojan://pass@h.example:443",
            "vmess://eyJ2IjoiMiJ9", "socks5://h.example:1080", "socks://h.example:1080"
        )
        val list = links.joinToString("\r\n")
        val encoded = Base64.getEncoder().encodeToString(list.toByteArray())
        for (text in links + list + encoded) {
            val result = previewImport("  $text\n", links = {
                assertEquals(text, it)
                "Узлы"
            }, amnezia = ::unexpected)
            assertEquals(ImportRoute.Links, result?.route)
        }
    }

    @Test fun vpnAndWgQuickGoToAmnezia() {
        for (text in listOf("vpn://sample", "[Interface]\nPrivateKey = sample",
            "\uFEFF# comment\r\n  [Interface]\r\n[Peer]")) {
            val result = previewImport(text, ::unexpected) {
                assertEquals(text, it)
                "AWG"
            }
            assertEquals(ImportRoute.Amnezia, result?.route)
        }
    }

    @Test fun xsteerIsOneInvitationAndNeedsNoInspection() {
        for (text in listOf("xs2://2/secret", "xs://secret")) {
            val result = previewImport(text, ::unexpected, ::unexpected)
            assertEquals(ImportRoute.XSteer, result?.route)
            assertFalse(result!!.summary.contains("secret"))
        }
        for (text in listOf("xs2://1/sample", "xs2://2/", "xs://", "xs://a\nxs://b",
            "xs2://2/sample\rvless://a", "xs://" + "a".repeat(174852))) {
            assertNull(previewImport(text, ::unexpected, ::unexpected))
        }
    }

    @Test fun subscriptionShowsOnlyHostWithoutFetching() {
        for (scheme in listOf("https", "http")) {
            val result = previewImport("$scheme://u:password@h.example/private?token=secret", ::unexpected, ::unexpected)
            assertEquals(ImportRoute.Subscription, result?.route)
            assertEquals("Подписка · h.example", result?.summary)
        }
    }

    @Test fun unknownAndEmptyResultsAreRejected() {
        for (text in listOf("WIFI:T:WPA;S:other;;", "mailto:a@b.example", "ftp://h.example",
            "https://", "https://bad address", "other://123", "несвязанный текст")) {
            assertNull(previewImport(text, links = { null }, amnezia = ::unexpected))
        }
        for (text in listOf("", " \t\n", "vpn://a\u0000b"))
            assertNull(previewImport(text, ::unexpected, ::unexpected))
    }
}
