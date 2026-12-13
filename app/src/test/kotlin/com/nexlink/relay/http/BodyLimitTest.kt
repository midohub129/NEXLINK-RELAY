package com.nexlink.relay.http

import com.nexlink.relay.pairing.EnrollmentCode
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import java.util.concurrent.atomic.AtomicLong

/** The 8 KiB limit is enforced while the stream is read, also without Content-Length (chunked). */
@Timeout(120)
class BodyLimitTest : HttpTestBase() {

    /** Sent without Content-Length, so it goes out chunked. */
    private class Chunked(private val data: ByteArray, private val chunk: Int = 1024) : OutgoingContent.WriteChannelContent() {
        override val contentType: ContentType = ContentType.Application.Json
        override suspend fun writeTo(channel: ByteWriteChannel) {
            var off = 0
            while (off < data.size) {
                val end = minOf(off + chunk, data.size)
                channel.writeFully(data.copyOfRange(off, end))
                channel.flush()
                off = end
            }
        }
    }

    private suspend fun ApplicationTestBuilder.validCreatePadded(size: Int, chunked: Boolean): HttpResponse {
        val ch = challenge(com.nexlink.relay.pairing.PopPurpose.PAIRING_CREATE, null)
        val json = createJson(Party("admin-body"), pid(), EnrollmentCode.hash(newCode()), ch)
        val bytes = json.toByteArray()
        require(bytes.size <= size) { "request is ${bytes.size} bytes" }
        val body = bytes + ByteArray(size - bytes.size) { ' '.code.toByte() }
        return if (chunked) client.post("/v1/pairings") { setBody(Chunked(body)) } else postJson("/v1/pairings", String(body))
    }

    @Test
    fun smallBodyIsProcessedNormally() = withApp(deps()) {
        assertEquals(HttpStatusCode.Created, validCreatePadded(1500, chunked = false).status)
    }

    @Test
    fun bodyOfExactly8KiBIsProcessed() = withApp(deps()) {
        assertEquals(HttpStatusCode.Created, validCreatePadded(8192, chunked = false).status)
    }

    @Test
    fun bodyOf8KiBPlusOneIsRejected() = withApp(deps()) {
        val r = validCreatePadded(8193, chunked = false)
        assertEquals(HttpStatusCode.BadRequest, r.status)
        assertEquals(HttpRules.REJECTED_BODY, r.bodyAsText())
    }

    @Test
    fun chunkedBodyWithinTheLimitIsProcessed() = withApp(deps()) {
        assertEquals(HttpStatusCode.Created, validCreatePadded(8192, chunked = true).status)
    }

    @Test
    fun chunkedBodyOverTheLimitWithoutContentLengthIsRejectedBeforeTheDatabaseIsTouched() = withApp(deps()) {
        connectCount.set(0)
        val r = client.post("/v1/pairings") { setBody(Chunked(ByteArray(20 * 1024) { ' '.code.toByte() })) }
        assertEquals(HttpStatusCode.BadRequest, r.status)
        assertEquals(HttpRules.REJECTED_BODY, r.bodyAsText())
        assertEquals(0, connectCount.get())
    }

    /** The reader gives up at the first byte past the limit; the producer is left blocked, not drained into memory. */
    @Test
    fun readingStopsAtTheLimitAndDoesNotConsumeTheRest() = runBlocking {
        val channel = ByteChannel()
        val written = AtomicLong()
        val total = 64L * 1024 * 1024
        val piece = ByteArray(1024) { 'a'.code.toByte() }
        val producer = launch(Dispatchers.Default) {
            while (written.get() < total) {
                channel.writeFully(piece)
                channel.flush()
                written.addAndGet(piece.size.toLong())
            }
        }
        assertNull(HttpRules.readLimited(channel, HttpRules.MAX_BODY_BYTES))
        delay(500)
        val atStop = written.get()
        delay(500)
        assertEquals(atStop, written.get(), "producer must be stalled once the reader stopped")
        assertTrue(written.get() < total / 4, "consumed ${written.get()} of $total bytes")
        producer.cancel()
        channel.cancel(null)
        Unit
    }

    @Test
    fun readLimitedReturnsExactlyWhatWasSentWithinTheLimit() = runBlocking {
        val channel = ByteChannel()
        val data = ByteArray(HttpRules.MAX_BODY_BYTES) { (it % 251).toByte() }
        launch(Dispatchers.Default) {
            channel.writeFully(data)
            channel.flushAndClose()
        }
        assertTrue(data.contentEquals(HttpRules.readLimited(channel, HttpRules.MAX_BODY_BYTES)))
        Unit
    }
}
