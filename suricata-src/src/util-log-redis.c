/* Copyright (C) 2007-2024 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

/**
 * \file
 *
 * \author Paulo Pacheco <fooinha@gmail.com>
 *
 * File-like output for logging:  redis
 */
#include "suricata-common.h" /* errno.h, string.h, etc. */
#include "util-log-redis.h"
#include "util-logopenfile.h"
#include "util-byte.h"
#include "util-debug.h"

#ifdef HAVE_LIBHIREDIS

#ifdef HAVE_LIBEVENT_PTHREADS
#include <event2/thread.h>
#endif /* HAVE_LIBEVENT_PTHREADS */

static const char *redis_lpush_cmd = "LPUSH";
static const char *redis_rpush_cmd = "RPUSH";
static const char *redis_publish_cmd = "PUBLISH";
static const char *redis_xadd_cmd = "XADD";
static const char *redis_default_key = "suricata";
static const char *redis_default_server = "127.0.0.1";
static const char *redis_default_format = "%s %s %s";
static const char *redis_stream_format = "%s %s * eve %s";
static const char *redis_stream_format_maxlen_tmpl = "%s %s MAXLEN %c %d * eve %s";

static int SCConfLogReopenSyncRedis(LogFileCtx *log_ctx);
static void SCLogFileCloseRedis(LogFileCtx *log_ctx);

#define REDIS_MAX_STREAM_LENGTH_DEFAULT 100000
#define REDIS_DEFAULT_TIMEOUT_MS        2000

static bool SCLogRedisIsBoundedList(const LogFileCtx *file_ctx)
{
    return file_ctx->redis_setup.list_maxlen > 0 &&
           (file_ctx->redis_setup.mode == REDIS_LIST_LPUSH ||
                   file_ctx->redis_setup.mode == REDIS_LIST_RPUSH);
}

static int SCLogRedisAppendListTrim(const LogFileCtx *file_ctx, redisContext *redis)
{
    const int maxlen = file_ctx->redis_setup.list_maxlen;
    const int trim_start = file_ctx->redis_setup.mode == REDIS_LIST_LPUSH ? 0 : -maxlen;
    const int trim_end = file_ctx->redis_setup.mode == REDIS_LIST_LPUSH ? maxlen - 1 : -1;

    return redisAppendCommand(
            redis, "LTRIM %s %d %d", file_ctx->redis_setup.key, trim_start, trim_end);
}

/**
 * Send the list insertion and trim as one hiredis pipeline. This limits the
 * list without adding a second network round trip and keeps the newest items
 * for both LPUSH and RPUSH.
 */
static int SCLogRedisWriteBoundedList(LogFileCtx *file_ctx, redisContext *redis, const char *string)
{
    if (redisAppendCommand(redis, file_ctx->redis_setup.format, file_ctx->redis_setup.command,
                file_ctx->redis_setup.key, string) != REDIS_OK ||
            SCLogRedisAppendListTrim(file_ctx, redis) != REDIS_OK) {
        SCLogWarning("Unable to queue bounded Redis list write: %s", redis->errstr);
        SCConfLogReopenSyncRedis(file_ctx);
        return -1;
    }

    for (size_t i = 0; i < 2; i++) {
        redisReply *reply = NULL;
        if (redisGetReply(redis, (void **)&reply) != REDIS_OK || reply == NULL) {
            if (reply != NULL) {
                freeReplyObject(reply);
            }
            SCLogWarning("Unable to receive bounded Redis list reply: %s", redis->errstr);
            SCConfLogReopenSyncRedis(file_ctx);
            return -1;
        }
        if (reply->type == REDIS_REPLY_ERROR) {
            SCLogWarning("Bounded Redis list write failed: %s", reply->str);
            freeReplyObject(reply);
            SCConfLogReopenSyncRedis(file_ctx);
            return -1;
        }
        freeReplyObject(reply);
    }
    return 0;
}

static void SCLogRedisConfigureListMaxLen(SCConfNode *redis_node, RedisSetup *setup)
{
    setup->list_maxlen = 0;
    if (redis_node == NULL)
        return;

    intmax_t maxlen;
    if (SCConfGetChildValueInt(redis_node, "list-maxlen", &maxlen) == 0)
        return;
    if (maxlen > INT_MAX)
        FatalError("Invalid redis list-maxlen: value too large");
    if (maxlen < 0)
        FatalError("Invalid redis list-maxlen: value must be non-negative");
    setup->list_maxlen = (int)maxlen;
}

static void SCLogRedisConfigureTimeoutMs(SCConfNode *redis_node, RedisSetup *setup)
{
    setup->timeout_ms = REDIS_DEFAULT_TIMEOUT_MS;
    if (redis_node == NULL)
        return;

    intmax_t timeout_ms;
    if (SCConfGetChildValueInt(redis_node, "timeout-ms", &timeout_ms) == 0)
        return;
    if (timeout_ms > INT_MAX)
        FatalError("Invalid redis timeout-ms: value too large");
    if (timeout_ms <= 0)
        FatalError("Invalid redis timeout-ms: value must be positive");
    setup->timeout_ms = (int)timeout_ms;
}

/**
 * \brief SCLogRedisInit() - Initializes global stuff before threads
 */
void SCLogRedisInit(void)
{
#ifdef HAVE_LIBEVENT_PTHREADS
    evthread_use_pthreads();
#endif /* HAVE_LIBEVENT_PTHREADS */
}

/** \brief SCLogRedisContextAlloc() - Allocates and initializes redis context
 */
static SCLogRedisContext *SCLogRedisContextAlloc(void)
{
    SCLogRedisContext* ctx = (SCLogRedisContext*) SCCalloc(1, sizeof(SCLogRedisContext));
    if (ctx == NULL) {
        FatalError("Unable to allocate redis context");
    }
    ctx->sync = NULL;
#if HAVE_LIBEVENT
    ctx->ev_base = NULL;
    ctx->async   = NULL;
#endif
    ctx->batch_count = 0;
    ctx->last_push = 0;
    ctx->tried = 0;

    return ctx;
}

#ifdef HAVE_LIBEVENT

static int SCConfLogReopenAsyncRedis(LogFileCtx *log_ctx);
#include <hiredis/adapters/libevent.h>

/** \brief SCLogRedisAsyncContextAlloc() - Allocates and initializes redis context with async
 */
static SCLogRedisContext *SCLogRedisContextAsyncAlloc(void)
{
    SCLogRedisContext* ctx = (SCLogRedisContext*) SCCalloc(1, sizeof(SCLogRedisContext));
    if (unlikely(ctx == NULL)) {
        FatalError("Unable to allocate redis context");
    }

    ctx->sync = NULL;
    ctx->async   = NULL;
    ctx->ev_base = NULL;
    ctx->connected = 0;
    ctx->batch_count = 0;
    ctx->last_push = 0;
    ctx->tried = 0;

    return ctx;
}

/** \brief SCRedisAsyncCommandCallback() Callback when reply from redis happens.
 *  \param ac redis async context
 *  \param r redis reply
 *  \param privdata opaque data with pointer to LogFileCtx
 */
static void SCRedisAsyncCommandCallback(redisAsyncContext *ac, void *r, void *privdata)
{
    redisReply *reply = r;
    LogFileCtx *log_ctx = privdata;
    SCLogRedisContext *ctx = log_ctx->redis;

    if (reply == NULL) {
        if (ctx->connected > 0)
            SCLogInfo("Missing reply from redis, disconnected.");
        ctx->connected = 0;
    } else {
        ctx->connected = 1;
        event_base_loopbreak(ctx->ev_base);
    }
}

/** \brief SCRedisAsyncEchoCommandCallback() Callback for an ECHO command reply
 *         This is used to check if redis is connected.
 *  \param ac redis async context
 *  \param r redis reply
 *  \param privdata opaque data with pointer to LogFileCtx
 */
static void SCRedisAsyncEchoCommandCallback(redisAsyncContext *ac, void *r, void *privdata)
{
    redisReply *reply = r;
    SCLogRedisContext * ctx = privdata;

    if (reply) {
       if (ctx->connected == 0) {
          SCLogNotice("Connected to Redis.");
          ctx->connected = 1;
          ctx->tried = 0;
       }
    } else {
       ctx->connected = 0;
       if (ctx->tried == 0) {
           SCLogWarning("Failed to connect to Redis... (will keep trying)");
       }
       ctx->tried = time(NULL);
    }
    event_base_loopbreak(ctx->ev_base);
}

/** \brief SCRedisAsyncEchoCommandCallback() Callback for an QUIT command reply
 *         Emits and awaits response for an async ECHO command.
 *         It's used for check if redis is alive.
 *  \param ctx redis context
 */
static void SCLogAsyncRedisSendEcho(SCLogRedisContext * ctx)
{
    redisAsyncCommand(ctx->async, SCRedisAsyncEchoCommandCallback, ctx, "ECHO suricata");
    event_base_dispatch(ctx->ev_base);
}

/** \brief SCRedisAsyncEchoCommandCallback() Callback for an QUIT command reply
 *         This is used to terminate connection with redis.
 *  \param ac redis async context
 *  \param r redis reply
 *  \param privdata opaque data with pointer to LogFileCtx
 */
static void SCRedisAsyncQuitCommandCallback(redisAsyncContext *ac, void *r, void *privdata)
{
    SCLogInfo("Disconnecting from redis!");
}

/** \brief QUIT command
 *         Emits and awaits response for an async QUIT command.
 *         It's used to disconnect with redis
 *  \param ctx redis context
 */
static void SCLogAsyncRedisSendQuit(SCLogRedisContext * ctx)
{
    if (ctx->connected) {
        redisAsyncCommand(ctx->async, SCRedisAsyncQuitCommandCallback, ctx, "QUIT");
        SCLogInfo("QUIT Command sent to redis. Connection will terminate!");
    }

    redisAsyncFree(ctx->async);
    event_base_dispatch(ctx->ev_base);
    ctx->async = NULL;
    event_base_free(ctx->ev_base);
    ctx->ev_base = NULL;
    ctx->connected = 0;
}

/** \brief SCConfLogReopenAsyncRedis() Open or re-opens connection to redis for logging.
 *  \param log_ctx Log file context allocated by caller
 */
static int SCConfLogReopenAsyncRedis(LogFileCtx *log_ctx)
{
    SCLogRedisContext * ctx = log_ctx->redis;
    const char *redis_server = log_ctx->redis_setup.server;
    int redis_port = log_ctx->redis_setup.port;

    /* only try to reconnect once per second */
    if (ctx->tried >= time(NULL)) {
        return -1;
    }

    if (strchr(redis_server, '/') == NULL) {
        ctx->async = redisAsyncConnect(redis_server, redis_port);
    } else {
        ctx->async = redisAsyncConnectUnix(redis_server);
    }

    if (ctx->ev_base != NULL) {
        event_base_free(ctx->ev_base);
        ctx->ev_base = NULL;
    }

    if (ctx->async == NULL) {
        SCLogError("Error allocate redis async.");
        ctx->tried = time(NULL);
        return -1;
    }

    if (ctx->async != NULL && ctx->async->err) {
        SCLogError("Error setting to redis async: [%s].", ctx->async->errstr);
        ctx->tried = time(NULL);
        return -1;
    }

    ctx->ev_base = event_base_new();

    if (ctx->ev_base == NULL) {
        ctx->tried = time(NULL);
        redisAsyncFree(ctx->async);
        ctx->async = NULL;
        return -1;
    }

    redisLibeventAttach(ctx->async, ctx->ev_base);

    log_ctx->redis = ctx;
    log_ctx->Close = SCLogFileCloseRedis;
    return 0;
}


/** \brief SCLogRedisWriteAsync() writes string to redis output in async mode
 *  \param file_ctx Log file context allocated by caller
 *  \param string Buffer to output
 */
static int SCLogRedisWriteAsync(LogFileCtx *file_ctx, const char *string, size_t string_len)
{
    SCLogRedisContext *ctx = file_ctx->redis;

    if (! ctx->connected) {
        if (SCConfLogReopenAsyncRedis(file_ctx) == -1) {
            return -1;
        }
        if (ctx->tried == 0) {
           SCLogNotice("Trying to connect to Redis");
        }
        SCLogAsyncRedisSendEcho(ctx);
    }

    if (!ctx->connected) {
        return -1;
    }

    if (ctx->async == NULL) {
        return -1;
    }

    redisAsyncCommand(ctx->async, SCRedisAsyncCommandCallback, file_ctx,
            file_ctx->redis_setup.format, file_ctx->redis_setup.command, file_ctx->redis_setup.key,
            string);

    event_base_loop(ctx->ev_base, EVLOOP_NONBLOCK);

    return 0;
}

#endif// HAVE_LIBEVENT

/** \brief SCConfLogReopenSyncRedis() Open or re-opens connection to redis for logging.
 *  \param log_ctx Log file context allocated by caller
 */
static int SCConfLogReopenSyncRedis(LogFileCtx *log_ctx)
{
    SCLogRedisContext *ctx = log_ctx->redis;

    if (ctx->sync != NULL) {
        redisFree(ctx->sync);
        ctx->sync = NULL;
    }
    ctx->batch_count = 0;

    /* only try to reconnect once per second */
    if (ctx->tried >= time(NULL)) {
        return -1;
    }

    const char *redis_server = log_ctx->redis_setup.server;
    int redis_port = log_ctx->redis_setup.port;
    int timeout_ms = log_ctx->redis_setup.timeout_ms;
    if (timeout_ms <= 0) {
        timeout_ms = REDIS_DEFAULT_TIMEOUT_MS;
    }
    struct timeval tv = {
        .tv_sec = timeout_ms / 1000,
        .tv_usec = (timeout_ms % 1000) * 1000,
    };

    if (strchr(redis_server, '/') == NULL) {
        ctx->sync = redisConnectWithTimeout(redis_server, redis_port, tv);
    } else {
        ctx->sync = redisConnectUnixWithTimeout(redis_server, tv);
    }
    if (ctx->sync == NULL) {
        SCLogError("Error connecting to redis server.");
        ctx->tried = time(NULL);
        return -1;
    }
    if (ctx->sync->err) {
        SCLogError("Error connecting to redis server: [%s].", ctx->sync->errstr);
        redisFree(ctx->sync);
        ctx->sync = NULL;
        ctx->tried = time(NULL);
        return -1;
    }
    if (redisSetTimeout(ctx->sync, tv) != REDIS_OK) {
        SCLogError("Error setting timeout on redis server [%s]: [%s].", redis_server,
                ctx->sync->errstr);
        redisFree(ctx->sync);
        ctx->sync = NULL;
        ctx->tried = time(NULL);
        return -1;
    }
    SCLogInfo("Connected to redis server [%s] (timeout=%dms).", log_ctx->redis_setup.server,
            timeout_ms);

    log_ctx->redis = ctx;
    log_ctx->Close = SCLogFileCloseRedis;
    return 0;
}
/** \brief SCLogRedisWriteSync() writes string to redis output in sync mode
 *  \param file_ctx Log file context allocated by caller
 *  \param string Buffer to output
 */
static int SCLogRedisWriteSync(LogFileCtx *file_ctx, const char *string)
{
    SCLogRedisContext *ctx = file_ctx->redis;
    int ret = -1;
    redisContext *redis = ctx->sync;
    if (redis == NULL) {
        SCConfLogReopenSyncRedis(file_ctx);
        redis = ctx->sync;
        if (redis == NULL) {
            SCLogDebug("Redis after re-open is not available.");
            return -1;
        }
    }

    /* synchronous mode */
    if (file_ctx->redis_setup.batch_size > 0) {
        if (redisAppendCommand(redis, file_ctx->redis_setup.format, file_ctx->redis_setup.command,
                    file_ctx->redis_setup.key, string) != REDIS_OK) {
            SCLogWarning("Unable to queue Redis command: %s", redis->errstr);
            SCConfLogReopenSyncRedis(file_ctx);
            return -1;
        }
        int queued = ctx->batch_count + 1;
        time_t now = time(NULL);
        if ((queued >= file_ctx->redis_setup.batch_size) || (ctx->last_push < now)) {
            int replies_expected = queued;
            if (SCLogRedisIsBoundedList(file_ctx)) {
                if (SCLogRedisAppendListTrim(file_ctx, redis) != REDIS_OK) {
                    SCLogWarning("Unable to queue bounded Redis list trim: %s", redis->errstr);
                    SCConfLogReopenSyncRedis(file_ctx);
                    return -1;
                }
                replies_expected++;
            }
            ctx->batch_count = 0;
            ctx->last_push = now;
            ret = 0;
            for (int i = 0; i < replies_expected; i++) {
                redisReply *reply = NULL;
                if (redisGetReply(redis, (void **)&reply) == REDIS_OK && reply != NULL) {
                    if (reply->type == REDIS_REPLY_ERROR) {
                        SCLogWarning("Redis pipelined command failed: %s", reply->str);
                        freeReplyObject(reply);
                        SCConfLogReopenSyncRedis(file_ctx);
                        return -1;
                    }
                    freeReplyObject(reply);
                } else {
                    if (reply != NULL) {
                        freeReplyObject(reply);
                    }
                    if (redis->err) {
                        SCLogInfo("Error when fetching reply: %s (%d)",
                                redis->errstr,
                                redis->err);
                    }
                    switch (redis->err) {
                        case REDIS_ERR_EOF:
                        case REDIS_ERR_IO:
#ifdef REDIS_ERR_TIMEOUT
                        case REDIS_ERR_TIMEOUT:
#endif
                            SCLogInfo("Reopening connection to redis server");
                            SCConfLogReopenSyncRedis(file_ctx);
                            redis = ctx->sync;
                            if (redis) {
                                SCLogInfo("Reconnected to redis server");
                                if (redisAppendCommand(redis, file_ctx->redis_setup.format,
                                            file_ctx->redis_setup.command,
                                            file_ctx->redis_setup.key, string) != REDIS_OK) {
                                    SCLogWarning(
                                            "Unable to queue Redis command after reconnect: %s",
                                            redis->errstr);
                                    SCConfLogReopenSyncRedis(file_ctx);
                                    return -1;
                                }
                                ctx->batch_count = 1;
                                return 0;
                            } else {
                                SCLogInfo("Unable to reconnect to redis server");
                                return -1;
                            }
                        default:
                            SCLogWarning("Unsupported error code %d", redis->err);
                            SCConfLogReopenSyncRedis(file_ctx);
                            return -1;
                    }
                }
            }
        } else {
            ctx->batch_count = queued;
            ret = 0;
        }
    } else {
        if (SCLogRedisIsBoundedList(file_ctx))
            return SCLogRedisWriteBoundedList(file_ctx, redis, string);

        redisReply *reply = redisCommand(redis, file_ctx->redis_setup.format,
                file_ctx->redis_setup.command, file_ctx->redis_setup.key, string);
        /* We may lose the reply if disconnection happens*/
        if (reply) {
            switch (reply->type) {
                case REDIS_REPLY_ERROR:
                    SCLogWarning("Redis error: %s", reply->str);
                    SCConfLogReopenSyncRedis(file_ctx);
                    break;
                case REDIS_REPLY_INTEGER:
                    SCLogDebug("Redis integer %lld", reply->integer);
                    ret = 0;
                    break;
                case REDIS_REPLY_STRING:
                    SCLogDebug("Redis string %s", reply->str);
                    ret = 0;
                    break;
                default:
                    SCLogError("Redis default triggered with %d", reply->type);
                    SCConfLogReopenSyncRedis(file_ctx);
                    break;
            }
            freeReplyObject(reply);
        } else {
            SCConfLogReopenSyncRedis(file_ctx);
        }
    }
    return ret;
}

/**
 * \brief LogFileWriteRedis() writes log data to redis output.
 * \param log_ctx Log file context allocated by caller
 * \param string buffer with data to write
 * \param string_len data length
 * \retval 0 on success;
 * \retval -1 on failure;
 */
int LogFileWriteRedis(void *lf_ctx, const char *string, size_t string_len)
{
    LogFileCtx *file_ctx = lf_ctx;
    if (file_ctx == NULL) {
        return -1;
    }

#if HAVE_LIBEVENT
    /* async mode on */
    if (file_ctx->redis_setup.is_async) {
        return SCLogRedisWriteAsync(file_ctx, string, string_len);
    }
#endif
    /* sync mode */
    if (! file_ctx->redis_setup.is_async) {
        return SCLogRedisWriteSync(file_ctx, string);
    }
    return -1;
}

/** \brief configure and initializes redis output logging
 *  \param conf ConfNode structure for the output section in question
 *  \param log_ctx Log file context allocated by caller
 *  \retval 0 on success
 */
int SCConfLogOpenRedis(SCConfNode *redis_node, void *lf_ctx)
{
    LogFileCtx *log_ctx = lf_ctx;

    if (log_ctx->threaded) {
        FatalError("redis does not support threaded output");
    }

    const char *redis_port = NULL;
    const char *redis_mode = NULL;

    int is_async = 0;

    if (redis_node) {
        log_ctx->redis_setup.server = SCConfNodeLookupChildValue(redis_node, "server");
        log_ctx->redis_setup.key = SCConfNodeLookupChildValue(redis_node, "key");

        redis_port = SCConfNodeLookupChildValue(redis_node, "port");
        redis_mode = SCConfNodeLookupChildValue(redis_node, "mode");

        (void)SCConfGetChildValueBool(redis_node, "async", &is_async);
    }
    if (!log_ctx->redis_setup.server) {
        log_ctx->redis_setup.server = redis_default_server;
        SCLogInfo("Using default redis server (127.0.0.1)");
    }
    if (!redis_port)
        redis_port = "6379";
    if (!redis_mode)
        redis_mode = "list";
    if (!log_ctx->redis_setup.key) {
        log_ctx->redis_setup.key = redis_default_key;
    }

#ifndef HAVE_LIBEVENT
    if (is_async) {
        SCLogWarning("async option not available.");
    }
    is_async = 0;
#endif //ifndef HAVE_LIBEVENT

    log_ctx->redis_setup.is_async = is_async;
    log_ctx->redis_setup.batch_size = 0;
    log_ctx->redis_setup.list_maxlen = 0;
    log_ctx->redis_setup.mode = REDIS_CHANNEL;
    SCLogRedisConfigureTimeoutMs(redis_node, &log_ctx->redis_setup);
    if (redis_node) {
        SCConfNode *pipelining = SCConfNodeLookupChild(redis_node, "pipelining");
        if (pipelining) {
            int enabled = 0;
            int ret;
            intmax_t val;
            ret = SCConfGetChildValueBool(pipelining, "enabled", &enabled);
            if (ret && enabled) {
                ret = SCConfGetChildValueInt(pipelining, "batch-size", &val);
                if (ret) {
                    if (val < 0 || val > INT_MAX) {
                        FatalError("Invalid redis pipelining batch-size");
                    }
                    log_ctx->redis_setup.batch_size = (int)val;
                } else {
                    log_ctx->redis_setup.batch_size = 10;
                }
            }
        }
    } else {
        log_ctx->redis_setup.batch_size = 0;
    }

    log_ctx->redis_setup.format = redis_default_format;
    if (!strcmp(redis_mode, "list") || !strcmp(redis_mode,"lpush")) {
        log_ctx->redis_setup.command = redis_lpush_cmd;
        log_ctx->redis_setup.mode = REDIS_LIST_LPUSH;
        SCLogRedisConfigureListMaxLen(redis_node, &log_ctx->redis_setup);
    } else if(!strcmp(redis_mode, "rpush")){
        log_ctx->redis_setup.command = redis_rpush_cmd;
        log_ctx->redis_setup.mode = REDIS_LIST_RPUSH;
        SCLogRedisConfigureListMaxLen(redis_node, &log_ctx->redis_setup);
    } else if(!strcmp(redis_mode,"channel") || !strcmp(redis_mode,"publish")) {
        log_ctx->redis_setup.command = redis_publish_cmd;
    } else if (!strcmp(redis_mode, "stream") || !strcmp(redis_mode, "xadd")) {
        int exact;
        intmax_t maxlen;
        log_ctx->redis_setup.command = redis_xadd_cmd;
        log_ctx->redis_setup.format = redis_stream_format;
        if (SCConfGetChildValueBool(redis_node, "stream-trim-exact", &exact) == 0) {
            exact = 0;
        }
        if (SCConfGetChildValueInt(redis_node, "stream-maxlen", &maxlen) == 0) {
            maxlen = REDIS_MAX_STREAM_LENGTH_DEFAULT;
        }
        if (maxlen > 0) {
            /* we do not need a lot of space here since we only build another
            format string, whose length is limited by the length of the
            maxlen integer formatted as a string */
            log_ctx->redis_setup.stream_format = SCCalloc(100, sizeof(char));
            snprintf(log_ctx->redis_setup.stream_format, 100, redis_stream_format_maxlen_tmpl, "%s",
                    "%s", exact ? '=' : '~', maxlen, "%s");
            log_ctx->redis_setup.format = log_ctx->redis_setup.stream_format;
        }
    } else {
        FatalError("Invalid redis mode: %s", redis_mode);
    }
    if (SCLogRedisIsBoundedList(log_ctx) && log_ctx->redis_setup.is_async) {
        FatalError("redis list-maxlen requires async: false");
    }

    /* store server params for reconnection */
    if (!log_ctx->redis_setup.server) {
        FatalError("Error allocating redis server string");
    }
    if (StringParseUint16(&log_ctx->redis_setup.port, 10, 0, (const char *)redis_port) < 0) {
        FatalError("Invalid value for redis port: %s", redis_port);
    }
    log_ctx->Close = SCLogFileCloseRedis;

#ifdef HAVE_LIBEVENT
    if (is_async) {
        log_ctx->redis = SCLogRedisContextAsyncAlloc();
    }
#endif /*HAVE_LIBEVENT*/
    if (! is_async) {
        log_ctx->redis = SCLogRedisContextAlloc();
        SCConfLogReopenSyncRedis(log_ctx);
    }
    return 0;
}

/** \brief SCLogFileCloseRedis() Closes redis log more
 *  \param log_ctx Log file context allocated by caller
 */
void SCLogFileCloseRedis(LogFileCtx *log_ctx)
{
    SCLogRedisContext * ctx = log_ctx->redis;
    if (ctx == NULL) {
        return;
    }
    /* asynchronous */
    if (log_ctx->redis_setup.is_async) {
#if HAVE_LIBEVENT == 1
        if (ctx->async) {
            if (ctx->connected > 0) {
                SCLogAsyncRedisSendQuit(ctx);
            }
            if (ctx->ev_base != NULL) {
                event_base_free(ctx->ev_base);
                ctx->ev_base = NULL;
            }
        }
#endif
    }

    /* synchronous */
    if (!log_ctx->redis_setup.is_async) {
        if (ctx->sync) {
            int replies_expected = ctx->batch_count;
            if (replies_expected > 0 && SCLogRedisIsBoundedList(log_ctx)) {
                if (SCLogRedisAppendListTrim(log_ctx, ctx->sync) == REDIS_OK) {
                    replies_expected++;
                } else {
                    SCLogWarning("Unable to queue final bounded Redis list trim: %s",
                            ctx->sync->errstr);
                }
            }
            for (int i = 0; i < replies_expected; i++) {
                redisReply *reply = NULL;
                if (redisGetReply(ctx->sync, (void **)&reply) != REDIS_OK) {
                    if (reply != NULL) {
                        freeReplyObject(reply);
                    }
                    break;
                }
                if (reply != NULL) {
                    freeReplyObject(reply);
                }
            }
            redisFree(ctx->sync);
            ctx->sync = NULL;
        }
        ctx->tried = 0;
        ctx->batch_count = 0;
    }

    if (ctx != NULL) {
        SCFree(ctx);
    }
}

#endif //#ifdef HAVE_LIBHIREDIS
