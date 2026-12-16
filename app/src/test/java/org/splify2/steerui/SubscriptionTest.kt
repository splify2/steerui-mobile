package org.splify2.steerui

import java.nio.file.Files
import java.util.Base64
import javax.crypto.KeyGenerator
import org.junit.Assert.*
import org.junit.Test

class SubscriptionTest {
    private val url = "https://panel.example/sub/abc/verysecret9876"
    private val full = """
        {
          "version":1,"title":"Тест · Максим","status":"throttled","reason":"Лимит",
          "expire":1767225600, "traffic":{"used":1234567890,"limit":50000000000,"reset":"month","reset_at":1767225600},
          "speed":{"down_mbps":30,"up_mbps":20},"devices":{"used":1,"limit":3},
          "install":{"enrolled":false,"device":"abc"},
          "nodes":[{"name":"Нидерланды · Амстердам 1","country":"NL","city":"Амстердам","role":"exit",
                    "paths":["direct","relay"],"address":"192.0.2.1"}],
          "min_client":{"steerui-mobile":"0.9.0","steer":"9.0.0"},"update_hours":4,
          "support":"https://t.me/support","telemetry":{"asked":true,"allowed":false},
          "enroll":"xs2://2/one-use","future":{"items":[null,false,1,{}]}
        }
    """.trimIndent()

    private fun parse(text: String, headers: Map<String, String> = emptyMap()) =
        parseSubscription(text.toByteArray(), url, headers::get)

    @Test fun v1FieldsAndUnknownKeys() {
        val reply = parse(full, mapOf("profile-title" to "fallback", "subscription-userinfo" to "expire=1")) as SubscriptionReply
        assertEquals(false, reply.enrolled)
        assertEquals("xs2://2/one-use", reply.enroll)
        assertEquals(SubscriptionInfo("Тест · Максим", "throttled", "Лимит", 1767225600L,
            Traffic(1234567890, 50000000000, "month", 1767225600), 30, 20, 1, 3,
            listOf(Location("Нидерланды · Амстердам 1", "NL", "Амстердам")),
            "0.9.0", 4, "https://t.me/support", false, true), reply.info)
        assertEquals(UPDATE_APP, reply.info.restriction("0.8.9", 0))
        assertEquals("Срок истёк", reply.info.restriction("0.9.0", 1767225600000L))
    }

    @Test fun minimalAndStatusGates() {
        val minimal = parse("""{"version":1}""") as SubscriptionReply
        assertNull(minimal.enroll)
        assertNull(minimal.enrolled)
        assertNull(minimal.info.telemetry)
        assertNotNull(minimal.info.restriction("0.9.0", 0))
        for (status in listOf("active", "expired", "blocked", "revoked", "quota", "throttled", "unknown")) {
            val reply = parse("""{"version":1,"status":"$status","enroll":"xs2://2/ticket"}""") as SubscriptionReply
            val allowed = status in setOf("active", "throttled")
            var called = false
            val state = reply.applyTo(null, "…9876", "0.9.0", 0, false, { true }) { called = true }
            assertEquals(status, allowed, called)
            assertEquals(status, allowed, state.restriction("0.9.0", 0) == null)
            assertTrue(state.info.statusText.any { it in 'А'..'я' })
        }
    }

    @Test fun fallbackKeepsInputIntact() {
        for (input in listOf("""{"version":2}""", """{"version":"1"}""", """{"version":1.1}""",
            """{"version":1}garbage""", "{broken", "vless://sample", "dmxlc3M6Ly9zYW1wbGU=",
            "xs2://2/one\nxs2://2/two")) {
            assertArrayEquals(input.toByteArray(), (parse(input) as Ordinary).body)
        }
    }

    @Test fun legacyHeadersAndTitle() {
        val title = "Тест · Максим"
        val encoded = "base64:" + Base64.getEncoder().encodeToString(title.toByteArray())
        val reply = parse("xs2://2/one\r\n", mapOf("profile-title" to encoded,
            "subscription-userinfo" to "extra=2; upload=2147483648; download = 13; total=0; expire=0",
            "profile-update-interval" to "6", "support-url" to "https://t.me/help")) as SubscriptionReply
        assertTrue(reply.textMode)
        assertEquals(title, reply.info.title)
        assertEquals(Traffic(2147483661, 0), reply.info.traffic)
        assertEquals(0L, reply.info.expire)
        assertEquals(6, reply.info.hours)
        assertEquals("https://t.me/help", reply.info.support)
        assertEquals("", profileTitle("base64:#"))
        assertEquals("Plain", profileTitle("Plain"))
        assertTrue(parseUserInfo("upload=-1;download=oops;total=;blah=1").isEmpty())
    }

    @Test fun supportLinksAndPublicLabels() {
        for (link in listOf("http://t.me/help", "tg://test", "javascript:alert(0)", "https://t.me@evil.example/a",
            "https://t.me.evil.example/a", "https://other.example/x", "https://t.me\\@evil.example")) {
            assertNull(supportUrl(link))
        }
        val info = (parse("""{"version":1,"title":"$url","reason":"verysecret9876","nodes":[
            {"name":"192.0.2.1:443"},{"name":"host.example"},{"name":"[::1]"}]}""") as SubscriptionReply).info
        assertEquals(STEER_SUBSCRIPTION, info.title)
        assertTrue(info.nodes.isEmpty())
        assertEquals("", info.reason)
        assertEquals("xlink #1 обрыв …/QUIC → …/TCP",
            "xlink #1 обрыв 192.0.2.1:443/QUIC → 203.0.113.1:443/TCP".subscriptionLog())
        assertEquals("…", "Ошибка $url".subscriptionLog())
    }

    @Test fun versionNumbersAndInstallId() {
        assertTrue(needsUpdate("0.9.0", "0.10.0"))
        assertTrue(needsUpdate("0.9.0", "0.9.1"))
        assertFalse(needsUpdate("0.10.0", "0.9.9"))
        assertFalse(needsUpdate("0.9", "0.9.0"))
        assertFalse(needsUpdate("0.9.1", ""))
        val ids = List(32) { newInstallId() }
        assertEquals(32, ids.toSet().size)
        assertTrue(ids.all { it.matches(Regex("[0-9a-f]{32}")) })
        assertEquals("steerui-mobile/0.9.0 android/14", clientHeader("0.9.0", "14"))
    }

    @Test fun previewRoutesOnlySteerPathsAndMasksThem() {
        fun preview(input: String) = previewImport(input, { error("node") }, { error("awg") })!!
        assertEquals(ImportRoute.SteerSubscription, preview("  $url\r\n").route)
        assertEquals("Подписка Steer · …9876", preview(url).summary)
        assertEquals("…9876", url.maskSubscription())
        assertTrue("https://panel.example:8443/sub/a_b-/ab-123".isSteerSubscription())
        for (link in listOf("http://host/sub/id/token", "https://host/sub/token", "https://host/p/sub/a/b",
            "https://host/sub/a/b/c", "https://host/sub/id/", "https://host/list?token=foo", "https://host/sub/a/%2Fb"))
            assertEquals(ImportRoute.Subscription, preview(link).route)
    }

    @Test fun encryptedDocumentSurvivesProfileChangesAndNeverCachesInvitation() {
        val state = SubscriptionState((parse(full) as SubscriptionReply).info, true, url.maskSubscription())
        val document = SubscriptionDocument(url, state)
        val serialized = document.encode()
        assertFalse(serialized.decodeToString().contains("one-use"))
        assertFalse(serialized.decodeToString().contains("192.0.2.1"))
        val dir = Files.createTempDirectory("steer-test").toFile()
        try {
            val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
            val id = "a".repeat(64)
            val subscription = ProfileStore.subscription(dir, id, key)
            val profile = ProfileStore(dir, id, key)
            subscription.save(serialized)
            profile.save("profile".toByteArray())
            profile.revoke()
            assertTrue(dir.listFiles()!!.none { it.readText().contains("verysecret9876") })
            val restored = SubscriptionDocument.decode(subscription.read())
            assertEquals(state, restored.state)
            assertEquals(url, restored.url)
            profile.delete()
            subscription.delete()
            assertTrue(dir.listFiles()!!.isEmpty())
        } finally { dir.deleteRecursively() }
    }

    @Test fun missingCorruptAndUndecryptableProfilesTriggerRecoveryButPendingIsIntact() {
        val dir = Files.createTempDirectory("steer-lost").toFile()
        try {
            val keys = KeyGenerator.getInstance("AES").apply { init(256) }
            val id = "b".repeat(64)
            val store = ProfileStore(dir, id, keys.generateKey())
            val otherKey = ProfileStore(dir, id, keys.generateKey())
            val reply = parse("""{"version":1,"status":"active","install":{"enrolled":true}}""") as SubscriptionReply
            fun needsRecovery(vault: ProfileStore): Boolean {
                val intact = subscriptionProfileIntact({ bytes ->
                    when (bytes.decodeToString()) {
                        "pending" -> XProfile(version = 2)
                        "valid" -> XProfile(version = 2, until = Long.MAX_VALUE)
                        else -> error("invalid profile")
                    }
                }, vault::read)
                return reply.applyTo(null, url.maskSubscription(), "0.9.0", 0, intact, { true }) {
                    fail("No invite in this reply")
                }.profileLost
            }
            assertTrue(needsRecovery(store))
            store.save("pending".toByteArray())
            assertFalse(needsRecovery(store))
            store.save("valid".toByteArray())
            assertFalse(needsRecovery(store))
            assertTrue(needsRecovery(otherKey))
            store.save("broken".toByteArray())
            assertTrue(needsRecovery(store))
            dir.resolve("xs-$id").writeBytes(ByteArray(5))
            assertTrue(needsRecovery(store))
        } finally { dir.deleteRecursively() }
    }

    @Test fun bootstrapClearsInvitationAndProfileEvenIfSaveFails() {
        val profile = "profile".toByteArray()
        lateinit var input: ByteArray
        val result = runCatching {
            bootstrapSubscription("xs2://2/one-use", xsImport = { data, pin, resume ->
                input = data
                assertNull(pin)
                assertFalse(resume)
                profile
            }) { throw java.io.IOException() }
        }
        assertTrue(result.exceptionOrNull() is java.io.IOException)
        assertTrue(input.all { it == 0.toByte() })
        assertTrue(profile.all { it == 0.toByte() })
    }
}
