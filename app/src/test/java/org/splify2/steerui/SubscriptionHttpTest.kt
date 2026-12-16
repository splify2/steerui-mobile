package org.splify2.steerui

import com.sun.net.httpserver.HttpServer
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.URL
import java.util.concurrent.CopyOnWriteArrayList
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

class SubscriptionHttpTest {
    // The default uses real loopback sockets. An explicit host-test option also
    // exercises the same requests where the sandbox denies socket(2) entirely.
    private val server = if (java.lang.Boolean.getBoolean("steer.test.inMemory")) null
        else HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    private val port = server?.address?.port ?: 8080
    private val url = "http://127.0.0.1:$port/sub/id/verysecret9876"
    private val install = newInstallId()
    private val client = clientHeader("0.9.0", "14")
    private val requests = CopyOnWriteArrayList<List<String?>>()
    private val registered = mutableListOf<String>()
    private val active = """{"version":1,"status":"active","install":{"enrolled":false},"enroll":"xs2://2/first"}"""
    private val enrolled = """{"version":1,"status":"active","install":{"enrolled":true}}"""
    private val replacement = active.replace("false", "true").replace("first", "replacement")
    @Volatile private var response = active
    @Volatile private var code = 200
    @Volatile private var location: String? = null
    @Volatile private var contentType = "text/plain; charset=UTF-8"
    @Volatile private var retry = "120"

    private fun headers() = mapOf("Retry-After" to retry, "Content-Type" to contentType, "Profile-Update-Interval" to "7",
        "Subscription-Userinfo" to "upload=1;download=2;total=35;expire=0", "Location" to location)

    @Before fun start() {
        if (server == null) return
        server.createContext("/") { exchange ->
            val h = exchange.requestHeaders
            requests.add(listOf(exchange.requestMethod, h.getFirst("Accept"), h.getFirst("x-steer-install"),
                h.getFirst("x-steer-client"), exchange.requestURI.path, h.getFirst("x-steer-reenroll")))
            headers().forEach { (key, value) -> if (value != null) exchange.responseHeaders.add(key, value) }
            val body = response.toByteArray()
            val status = if (exchange.requestURI.path == "/moved") 200 else code
            val sendBody = status == 200 || status == 410
            exchange.sendResponseHeaders(status, if (sendBody) body.size.toLong() else -1)
            exchange.responseBody.use { if (sendBody) it.write(body) }
        }
        server.start()
    }
    @After fun stop() { server?.stop(0) }

    private inner class InMemory(target: URL) : HttpURLConnection(target) {
        override fun connect() = Unit
        override fun disconnect() = Unit
        override fun usingProxy() = false
        override fun getResponseCode(): Int {
            assertFalse(instanceFollowRedirects)
            assertFalse(useCaches)
            assertTrue(readTimeout > 0 && connectTimeout > 0)
            requests.add(listOf(requestMethod, getRequestProperty("Accept"), getRequestProperty("x-steer-install"),
                getRequestProperty("x-steer-client"), url.path, getRequestProperty("x-steer-reenroll")))
            return if (url.path == "/moved") 200 else code
        }
        override fun getHeaderField(name: String) = headers().entries.firstOrNull { it.key.equals(name, true) }?.value
        override fun getInputStream() = response.byteInputStream()
        override fun getErrorStream() = response.byteInputStream()
    }

    private fun get(reenroll: Boolean = false) = if (server != null) fetchSubscription(url, install, client, reenroll)
        else fetchSubscription(url, install, client, reenroll, ::InMemory)
    private fun refresh(previous: SubscriptionState? = null, intact: Boolean = false, canRegister: Boolean = true) =
        (get() as SubscriptionReply).applyTo(previous, url.maskSubscription(), "0.9.0", 0, intact, { canRegister }) {
            registered.add(it)
        }

    private var time = PollTime()
    private var now = System.currentTimeMillis()

    // Recreate the session for every action, retaining only the persisted clock
    // and subscription document, as on a fresh launch.
    private fun update(
        previous: SubscriptionState? = null, intact: Boolean = false, manual: Boolean = false,
        body: String = enrolled, recovery: String = replacement, recoveryCode: Int = 200,
        bootstrapFails: Boolean = false
    ): SubscriptionState {
        val session = SubscriptionSession(time, { time = it }, { reenroll ->
            if (reenroll) {
                assertTrue(time.manualOnly)
                assertEquals(now + 600_000L, time.reenrollAt)
            }
            response = if (reenroll) recovery else body
            code = if (reenroll) recoveryCode else 200
            get(reenroll)
        }, { now })
        val poll = if (manual) null else requireNotNull(session.poll(12, force = true))
        val state = session.resolve(poll, previous, url.maskSubscription(), "0.9.0", intact, { true }) { invite ->
            bootstrapSubscription(invite, xsImport = { input, pin, resume ->
                assertNull(pin)
                assertFalse(resume)
                registered.add(input.decodeToString())
                if (bootstrapFails) null else "profile".toByteArray()
            }) { assertEquals("profile", it.decodeToString()) }
        }
        val bytes = SubscriptionDocument(url, state).encode()
        assertFalse(bytes.decodeToString().contains("xs2://"))
        return SubscriptionDocument.decode(bytes).state
    }

    @Test fun sameInstallAndNoPinForInitialAndAutomaticRegistration() {
        val first = update(body = active)
        now += MIN_POLL
        val intact = update(first, intact = true)
        now += MIN_POLL
        val recovered = update(intact)
        assertTrue(recovered.registered)
        assertFalse(recovered.profileLost)
        assertFalse(time.manualOnly)
        assertNull(recovered.restriction("0.9.0"))
        assertEquals(listOf("xs2://2/first", "xs2://2/replacement"), registered)
        assertEquals(listOf(null, null, null, "1"), requests.map { it.last() })
        requests.forEach {
            assertEquals(listOf("GET", "application/json", install, client, "/sub/id/verysecret9876"), it.dropLast(1))
        }
        now += MIN_POLL
        val lostAgain = update(recovered)
        assertTrue(lostAgain.profileLost)
        assertEquals(1, requests.count { it.last() == "1" })
        now = time.nextReenroll
        assertTrue(update(lostAgain).profileLost)
        assertEquals(1, requests.count { it.last() == "1" })
        assertTrue(update(lostAgain, manual = true).registered)
        now += MIN_REENROLL
        assertTrue(update(recovered).registered)
        assertEquals(3, requests.count { it.last() == "1" })
    }

    @Test fun failureIsStickyAcrossPollsAndManualRetryRespectsLocalDeadline() {
        val lost = update(recoveryCode = 503)
        assertTrue(lost.profileLost)
        assertEquals(UNAVAILABLE, lost.error)
        val deadline = time.nextReenroll
        assertEquals("Повторить через 10 мин", retryText(deadline, now))
        now += MIN_POLL
        val stillLost = update(lost)
        assertTrue(stillLost.profileLost)
        assertEquals(deadline, time.nextReenroll)
        now = deadline - 1
        assertEquals("Повторить через 1 мин", retryText(deadline, now))
        assertEquals(stillLost, update(stillLost, manual = true))
        now = deadline
        assertTrue(update(stillLost).profileLost)
        assertEquals(listOf(null, "1", null, null), requests.map { it.last() })
        assertTrue(update(stillLost, manual = true).registered)
        assertEquals("1", requests.last().last())
        assertEquals(listOf("xs2://2/replacement"), registered)
    }

    @Test fun noRetryLoopOnMissingInviteOrFailedBootstrap() {
        var lost = update(recovery = enrolled)
        assertTrue(lost.profileLost)
        assertEquals(2, requests.size)
        now += MIN_REENROLL
        lost = update(lost, manual = true, bootstrapFails = true)
        assertTrue(lost.profileLost)
        assertNotNull(lost.error)
        now += MIN_REENROLL
        assertTrue(update(lost).profileLost)
        now += MIN_POLL
        assertTrue(update(lost, body = "xs2://2/text").profileLost)
        now += MIN_POLL
        assertTrue(update(lost, body = replacement).profileLost)
        assertEquals(listOf(null, "1", "1", null, null, null), requests.map { it.last() })
        assertEquals(1, registered.size)
        assertTrue(update(lost, manual = true).registered)
    }

    @Test fun restoredProfileAndDenialCancelRecovery() {
        val lost = update(recoveryCode = 503)
        now += MIN_REENROLL
        val found = update(lost, manual = true, intact = true)
        assertTrue(found.registered)
        assertFalse(found.profileLost)
        assertEquals(listOf(null, "1", null), requests.map { it.last() })
        now += MIN_POLL
        val denied = update(found, recoveryCode = 410, recovery = "revoked: Отозвано владельцем")
        assertEquals("Отозвана", denied.restriction("0.9.0"))
        assertEquals("Отозвано владельцем", denied.reason)
        assertFalse(denied.canReenroll("0.9.0"))
        assertTrue(registered.isEmpty())
    }

    @Test fun rateLimitUsesLaterOfLocalAndServerDeadlines() {
        val lost = update(recoveryCode = 429)
        assertTrue(lost.profileLost)
        assertTrue(time.retryAt >= now + 120_000L)
        assertEquals(now + 600_000L, time.nextReenroll)
        now = time.nextReenroll
        retry = "1800"
        val limited = update(lost, manual = true, recoveryCode = 429)
        assertTrue(limited.profileLost)
        assertEquals(time.retryAt, time.nextReenroll)
        assertTrue(time.nextReenroll > now + MIN_REENROLL)
        assertEquals(time.retryAt, time.next(12, force = true))
        now = time.retryAt - 60_001L
        assertEquals("Повторить через 2 мин", retryText(time.nextReenroll, now))
        assertTrue(update(limited, manual = true).profileLost)
        assertEquals(3, requests.size)
        now = time.retryAt
        assertTrue(update(limited, manual = true).registered)
    }

    @Test fun onlyEligibleJsonCanTriggerRecovery() {
        for (body in listOf(enrolled.replace("active", "blocked"),
            enrolled.dropLast(1) + ""","min_client":{"steerui-mobile":"1.0"}}""",
            enrolled.replace("true", "false"), """{"version":1,"status":"active"}""")) {
            assertFalse(update(body = body).profileLost)
            now += MIN_POLL
        }
        assertTrue(update(intact = true).registered)
        assertTrue(requests.none { it.last() != null })
        assertTrue(registered.isEmpty())
        now += MIN_POLL
        val blocked = update(recovery = replacement.replace("active", "blocked"))
        assertEquals("Заблокирована", blocked.restriction("0.9.0"))
        assertFalse(blocked.profileLost)
        assertTrue(registered.isEmpty())
    }

    @Test fun registerThenRefreshAndRecoverLostProfile() {
        val first = refresh()
        assertTrue(first.registered)
        assertEquals(listOf("xs2://2/first"), registered)
        response = replacement
        val second = refresh(first, intact = true)
        assertNull(second.error)
        assertEquals(1, registered.size)
        response = enrolled
        val lost = refresh(second)
        assertTrue(lost.profileLost)
        assertEquals(PROFILE_LOST, lost.restriction("0.9.0"))
        response = replacement
        assertTrue(refresh(lost).registered)
        assertEquals(listOf("xs2://2/first", "xs2://2/replacement"), registered)
        assertEquals(4, requests.size)
        requests.forEach { assertEquals(listOf("GET", "application/json", install, client,
            "/sub/id/verysecret9876", null), it) }
    }

    @Test fun noRegistrationWhenBlockedOutdatedOrOutOfSlots() {
        response = active.replace("active", "blocked")
        val blocked = refresh()
        assertEquals("Заблокирована", blocked.restriction("0.9.0"))
        response = active.dropLast(1) + ""","min_client":{"steerui-mobile":"0.10.0"}}"""
        assertEquals(UPDATE_APP, refresh().restriction("0.9.0"))
        response = """{"version":1,"status":"active","devices":{"used":3,"limit":3},"install":{"enrolled":false}}"""
        assertTrue(refresh().error!!.contains("мест"))
        response = active
        assertFalse(refresh(intact = true, canRegister = false).registered)
        val failed = (get() as SubscriptionReply).applyTo(null, "…9876", "0.9.0", 0, false, { true }) {
            throw IllegalStateException(url)
        }
        assertFalse(failed.registered)
        assertFalse(failed.error!!.contains("verysecret"))
        assertTrue(registered.isEmpty())
    }

    @Test fun disownedCredentialIsReplacedOnlyWhenIdle() {
        val initial = refresh()
        response = active.replace("first", "new")
        val waiting = refresh(initial, intact = true, canRegister = false)
        assertNotNull(waiting.restriction("0.9.0"))
        assertEquals(1, registered.size)
        val renewed = refresh(waiting, intact = true)
        assertEquals(listOf("xs2://2/first", "xs2://2/new"), registered)
        response = """{"version":1,"status":"throttled","install":{"enrolled":true}}"""
        val limited = refresh(renewed, intact = true)
        assertNull(limited.restriction("0.9.0"))
        response = """{"version":1,"status":"active","install":{"enrolled":true},
            "min_client":{"steerui-mobile":"0.10.0"}}"""
        val outdated = refresh(limited, intact = true)
        assertEquals(UPDATE_APP, outdated.restriction("0.9.0"))
        assertNull(outdated.restriction("0.10.0"))
        assertEquals(2, registered.size)
    }

    @Test fun textModeAndOrdinarySubscription() {
        response = "xs2://2/plain\n"
        val state = refresh()
        assertEquals(Traffic(3, 35), state.info.traffic)
        assertEquals(7, state.info.hours)
        assertTrue(refresh(state, intact = true).registered)
        assertEquals(1, registered.size)
        val blocked = state.copy(info = state.info.copy(status = "revoked"))
        assertNotNull(refresh(blocked, intact = true).restriction("0.9.0"))
        response = "vless://payload\n"
        assertArrayEquals(response.toByteArray(), (get() as Ordinary).body)
    }

    @Test fun errorsAndPollClock() {
        val state = refresh()
        code = 404
        val missing = get() as SubscriptionFailure
        assertEquals(NOT_FOUND, missing.message)
        assertEquals(NOT_FOUND, state.failed(missing).restriction("0.9.0"))
        code = 410
        assertEquals(INACTIVE, (get() as SubscriptionFailure).message)
        code = 503
        val temporary = get() as SubscriptionFailure
        assertEquals(UNAVAILABLE, temporary.message)
        assertNull(state.failed(temporary).restriction("0.9.0"))
        code = 429
        val now = System.currentTimeMillis()
        val retry = (get() as SubscriptionFailure).retryAt
        assertTrue(retry >= now + 120000)
        assertEquals(retry, PollTime(now, retry).next(12, force = true))
        assertEquals(retry, PollTime(now, retry).next(12, force = false))
        assertEquals(now + 60000, PollTime(now).next(12, force = true))
        assertEquals(now + 43200000, PollTime(now).next(12, force = false))
        assertEquals(now + 60000, retryAfter("5", now))
        assertEquals(120000, retryAfter("Thu, 01 Jan 1970 00:02:00 GMT", 0))
    }

    @Test fun text410DisplaysStatusAndSanitizedFirstLineAndBlocksConnection() {
        val state = refresh()
        code = 410
        response = "blocked: По\u0000 запросу\u007F: пауза\u202E\u2028\r\nвторая строка"
        val failure = get() as SubscriptionFailure
        assertEquals("Заблокирована: По запросу: пауза", failure.message)
        val blocked = state.failed(failure)
        assertFalse(blocked.registered)
        assertEquals("Заблокирована", blocked.statusText)
        assertEquals("По запросу: пауза", blocked.reason)
        assertEquals("Заблокирована", blocked.restriction("0.9.0"))
        val restored = SubscriptionDocument.decode(SubscriptionDocument(url, blocked).encode()).state
        assertEquals(blocked, restored)
        assertEquals(blocked.statusText, restored.failed(SubscriptionFailure(UNAVAILABLE)).statusText)
        response = "quota: "
        assertEquals("Трафик исчерпан", (get() as SubscriptionFailure).message)
        response = "revoked: " + "Я".repeat(150)
        val cut = state.failed(get() as SubscriptionFailure)
        assertEquals("Отозвана", cut.statusText)
        assertEquals("Я".repeat(95), cut.reason)
    }

    @Test fun malformed410RemainsInactiveAndDoesNotExposeSecrets() {
        val state = refresh()
        code = 410
        for (body in listOf("", "not a status", "active: ok", "<html>error</html>")) {
            response = body
            assertEquals(INACTIVE, state.failed(get() as SubscriptionFailure).restriction("0.9.0"))
        }
        for (reason in listOf(url, "very\u0000secret9876", "xs2://2/one-use", "192.0.2.1:443")) {
            response = "expired: $reason"
            val failure = get() as SubscriptionFailure
            assertEquals("Срок истёк", failure.message)
            assertEquals("", state.failed(failure).reason)
        }
        contentType = "text/html"
        response = "blocked: error"
        assertEquals(INACTIVE, (get() as SubscriptionFailure).message)
    }

    @Test fun redirectsStayOnOriginalHost() {
        code = 302
        location = "http://localhost:$port/moved"
        assertTrue(get() is SubscriptionFailure)
        assertEquals(1, requests.size)
        location = "/moved"
        assertTrue(get() is SubscriptionReply)
        assertEquals(3, requests.size)
        assertEquals(listOf("GET", "application/json", install, client, "/moved", null), requests.last())
    }
}
