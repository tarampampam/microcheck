/*
 * http(s)check - Lightweight HTTP healthcheck utility for Docker containers
 *
 * A minimal, statically-linked HTTP client designed for container healthchecks.
 * Returns exit code 0 for successful 2xx responses, 1 otherwise.
 *
 * When compiled with WITH_TLS, supports HTTPS via mbedTLS.
 */

// NOTE for me in the future: do not use `fprintf` / `snprintf` and other
// similar functions to keep result binary small

#include "../lib/cli/cli.h"
#include "../lib/http/http.h"
#include "version.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

// the next line is to enable TLS support; comment it out to disable TLS
// #define WITH_TLS

#ifdef WITH_TLS
#include "../lib/mbedtls4/include/mbedtls/error.h"
#include "../lib/mbedtls4/include/mbedtls/mbedtls_config.h"
#include "../lib/mbedtls4/include/mbedtls/net_sockets.h"
#include "../lib/mbedtls4/include/mbedtls/ssl.h"
#include "../lib/mbedtls4/tf-psa-crypto/include/psa/crypto.h"
#endif

#ifndef WITH_TLS
#define APP_NAME "httpcheck"
#else
#define APP_NAME "httpscheck"
#endif

/* Exit codes */
#define EXIT_SUCCESS_CODE 0
#define EXIT_FAILURE_CODE 1

#define MAX_HEADER_LEN 512

/* HTTP status code ranges */
#define HTTP_STATUS_SUCCESS_MIN 200
#define HTTP_STATUS_SUCCESS_MAX 299

/* Timeout limits (1 second to 1 hour) */
#define MIN_TIMEOUT 1
#define MAX_TIMEOUT 3600

/* Connect timeout limits */
#define MIN_CONNECT_TIMEOUT_MS 1 // 0.001 seconds minimum

/* Port range validation */
#define MIN_PORT 1
#define MAX_PORT 65535

/* Flag names */
#define FLAG_METHOD_SHORT "m"
#define FLAG_METHOD_LONG "method"
#define FLAG_METHOD_ENV_LONG "method-env"
#define FLAG_USER_AGENT_SHORT "u"
#define FLAG_USER_AGENT_LONG "user-agent"
#define FLAG_USER_AGENT_ENV_LONG "user-agent-env"
#define FLAG_TIMEOUT_SHORT "t"
#define FLAG_TIMEOUT_LONG "timeout"
#define FLAG_TIMEOUT_ENV_LONG "timeout-env"
#define FLAG_HEADER_SHORT "H"
#define FLAG_HEADER_LONG "header"
#define FLAG_BASIC_AUTH_LONG "basic-auth"
#define FLAG_BASIC_AUTH_ENV_LONG "basic-auth-env"
#define FLAG_HOST_LONG "host"
#define FLAG_HOST_ENV_LONG "host-env"
#define FLAG_PORT_SHORT "p"
#define FLAG_PORT_LONG "port"
#define FLAG_PORT_ENV_LONG "port-env"
#define FLAG_CONNECT_TIMEOUT_LONG "connect-timeout"
#define FLAG_CONNECT_TIMEOUT_ENV_LONG "connect-timeout-env"

#define ERR_FAILED_TO_SETUP_SIG_HANDLER "Error: failed to setup signal handler"
#define ERR_ALLOCATION_FAILED "Error: memory allocation failed\n"
#define ERR_UNKNOWN_PARSING_ERROR "unknown parsing flags error"
#define ERR_NO_URL_PROVIDED "Error: no URL provided\n"
#define ERR_TOO_MANY_URLS "Error: too many URLs provided (only one allowed)\n"
#define ERR_INTERRUPTED "Error: operation interrupted by signal\n"
#define ERR_INVALID_TIMEOUT "Error: invalid timeout value\n"
#define ERR_INVALID_CONNECT_TIMEOUT "Error: invalid connect timeout value\n"
#define ERR_INVALID_PORT "Error: port must be between 1 and 65535\n"
#define ERR_INVALID_HEADER_FORMAT                                              \
  "Error: invalid header format (expected 'Name: Value')\n"
#define ERR_HEADER_TOO_LONG "Error: header too long (max 512 chars)\n"
#define ERR_INVALID_BASIC_AUTH                                                 \
  "Error: basic auth must be in format 'username:password'\n"
#define ERR_EMPTY_HOST "Error: host cannot be empty\n"
#define ERR_URL_CONTAINS_CRLF "Error: URL contains invalid characters (CR/LF)\n"
#define ERR_URL_EMPTY_HOSTNAME "Error: URL hostname cannot be empty\n"
#define ERR_URL_INVALID_CHARS_AFTER_PORT                                       \
  "Error: invalid characters after port in URL\n"
#define ERR_URL_INVALID_PORT "Error: invalid port in URL\n"
#define ERR_URL_INVALID_IPV6_HOST                                              \
  "Error: invalid IPv6 address in URL (expected [address] or "                 \
  "[address]:port)\n"
#define ERR_URL_PARSING_FAILED "Error: invalid URL format\n"
#define ERR_HTTPS_NOT_SUPPORTED                                                \
  "Error: HTTPS not supported in this build, use httpscheck binary instead\n"
#define ERR_SOCKET_ERROR "Error: socket error\n"
#define ERR_TIMEOUT "Error: operation timed out\n"
#define ERR_DOMAIN_RESOLVING_ERROR "Error: failed to resolve domain name\n"
#define ERR_BAD_REQUEST_ERROR "Error: failed to build HTTP request\n"
#define ERR_BAD_RESPONSE_ERROR "Error: invalid HTTP response from server\n"
#define ERR_TLS_ERROR "Error: TLS/SSL error occurred\n"
#define ERR_REQUEST_UNSUCCESS                                                  \
  "Error: server responded with non-success status\n"
#define ERR_UNKNOWN_ERROR "Error: unknown error occurred\n"

/* Global flag for signal handling - volatile ensures visibility across signal
 * handler */
static volatile sig_atomic_t interrupted = 0;

#ifdef WITH_TLS
#define EXAMPLES_SCHEME "https://"
#else
#define EXAMPLES_SCHEME "http://"
#endif

static const cli_app_meta_t APP_META = {
    .name = APP_NAME,
    .version = APP_VERSION,
#ifndef WITH_TLS
    .description =
        "Simple HTTP healthcheck utility for Docker containers.\n"
        "Exits with code 0 if server responds with 2xx status, 1 otherwise.",
#else
    .description =
        "Simple HTTP/HTTPS healthcheck utility for Docker containers.\n"
        "Exits with code 0 if server responds with 2xx status, 1 otherwise.\n\n"

        "  WARNING: This tool does NOT verify SSL/TLS certificates!\n"
        "  It accepts ANY certificate, including self-signed and expired "
        "ones.\n"
        "  Use ONLY for internal healthchecks, NOT for security-sensitive "
        "connections.",
#endif
    .usage = "[OPTIONS] URL",
    .examples =
        "  # Basic healthcheck\n"
#ifdef WITH_TLS
        "  " APP_NAME " https://127.0.0.1\n"
#endif
        "  " APP_NAME " http://127.0.0.1\n"
#ifdef WITH_TLS
        "\n"
        "  # Protocol auto-detection (tries HTTPS first, falls back to HTTP)\n"
        "  " APP_NAME " 127.0.0.1:8080/health\n"
#endif
        "\n"
        "  # HEAD request to specific port\n"
        "  " APP_NAME " -" FLAG_METHOD_SHORT " HEAD " EXAMPLES_SCHEME
        "127.0.0.1:8080\n\n"

        "  # With custom headers\n"
        "  " APP_NAME " -" FLAG_HEADER_SHORT
        " \"Authorization: Bearer token\" " EXAMPLES_SCHEME "127.0.0.1\n\n"

        "  # With Basic Authentication\n"
        "  " APP_NAME " --" FLAG_BASIC_AUTH_LONG " user:pass " EXAMPLES_SCHEME
        "127.0.0.1/admin\n\n"

        "  # Using environment variables\n"
        "  USE_METHOD=DELETE " APP_NAME " --" FLAG_METHOD_ENV_LONG
        "=USE_METHOD " EXAMPLES_SCHEME "127.0.0.1\n\n"

        "  # Override port from environment (useful in Docker)\n"
        "  APP_PORT=8080 " APP_NAME " --" FLAG_PORT_ENV_LONG
        "=APP_PORT " EXAMPLES_SCHEME "localhost\n\n"

        "  # Override both host and port\n"
        "  " APP_NAME " --" FLAG_HOST_LONG " 10.0.0.1 --" FLAG_PORT_LONG
        " 9000 " EXAMPLES_SCHEME "localhost:8080\n\n"

        "  # IPv6 address (must be enclosed in brackets)\n"
        "  " APP_NAME " " EXAMPLES_SCHEME "[::1]:8080/health\n\n"

        "  # Multiple custom headers with timeout\n"
        "  " APP_NAME " -" FLAG_TIMEOUT_SHORT " 10 -" FLAG_HEADER_SHORT
        " \"Accept: application/json\" -" FLAG_HEADER_SHORT
        " \"X-Request-ID: 123\" " EXAMPLES_SCHEME "api.example.com\n"};

static const cli_flag_meta_t METHOD_FLAG_META = {
    .short_name = FLAG_METHOD_SHORT,
    .long_name = FLAG_METHOD_LONG,
    .description = "HTTP method to use",
    .env_variable = "CHECK_METHOD",
    .type = FLAG_TYPE_STRING,
    .default_value.string_value = "GET",
};

static const cli_flag_meta_t METHOD_ENV_FLAG_META = {
    .long_name = FLAG_METHOD_ENV_LONG,
    .description = "Change env variable name for --" FLAG_METHOD_LONG,
    .type = FLAG_TYPE_STRING,
};

static const cli_flag_meta_t USER_AGENT_FLAG_META = {
    .short_name = FLAG_USER_AGENT_SHORT,
    .long_name = FLAG_USER_AGENT_LONG,
    .description = "User-Agent header value",
    .env_variable = "CHECK_USER_AGENT",
    .type = FLAG_TYPE_STRING,
    .default_value.string_value = "healthcheck/" APP_VERSION " (" APP_NAME ")",
};

static const cli_flag_meta_t USER_AGENT_ENV_FLAG_META = {
    .long_name = FLAG_USER_AGENT_ENV_LONG,
    .description = "Change env variable name for --" FLAG_USER_AGENT_LONG,
    .type = FLAG_TYPE_STRING,
};

static const cli_flag_meta_t TIMEOUT_FLAG_META = {
    .short_name = FLAG_TIMEOUT_SHORT,
    .long_name = FLAG_TIMEOUT_LONG,
    .description = "Request timeout in seconds",
    .env_variable = "CHECK_TIMEOUT",
    .type = FLAG_TYPE_STRING,
    .default_value.string_value = "5",
};

static const cli_flag_meta_t TIMEOUT_ENV_FLAG_META = {
    .long_name = FLAG_TIMEOUT_ENV_LONG,
    .description = "Change env variable name for --" FLAG_TIMEOUT_LONG,
    .type = FLAG_TYPE_STRING,
};

static const cli_flag_meta_t CONNECT_TIMEOUT_FLAG_META = {
    .long_name = FLAG_CONNECT_TIMEOUT_LONG,
#ifndef WITH_TLS
    .description = "TCP connect timeout in seconds (float, e.g. 0.5)",
#else
    .description =
        "TCP connect and TLS handshake timeout in seconds (float, e.g. 0.5)",
#endif
    .env_variable = "CHECK_CONNECT_TIMEOUT",
    .type = FLAG_TYPE_STRING,
    .default_value.string_value = "0.25",
};

static const cli_flag_meta_t CONNECT_TIMEOUT_ENV_FLAG_META = {
    .long_name = FLAG_CONNECT_TIMEOUT_ENV_LONG,
    .description = "Change env variable name for --" FLAG_CONNECT_TIMEOUT_LONG,
    .type = FLAG_TYPE_STRING,
};

static const cli_flag_meta_t HEADER_FLAG_META = {
    .short_name = FLAG_HEADER_SHORT,
    .long_name = FLAG_HEADER_LONG,
    .description = "Add custom HTTP header (can be used multiple times)",
    .type = FLAG_TYPE_STRINGS,
};

static const cli_flag_meta_t BASIC_AUTH_FLAG_META = {
    .long_name = FLAG_BASIC_AUTH_LONG,
    .description = "Basic auth credentials (username:password)",
    .env_variable = "CHECK_BASIC_AUTH",
    .type = FLAG_TYPE_STRING,
};

static const cli_flag_meta_t BASIC_AUTH_ENV_FLAG_META = {
    .long_name = FLAG_BASIC_AUTH_ENV_LONG,
    .description = "Change env variable name for --" FLAG_BASIC_AUTH_LONG,
    .type = FLAG_TYPE_STRING,
};

static const cli_flag_meta_t HOST_FLAG_META = {
    .long_name = FLAG_HOST_LONG,
    .description = "Override hostname (or IPv4/IPv6 address) from URL",
    .env_variable = "CHECK_HOST",
    .type = FLAG_TYPE_STRING,
};

static const cli_flag_meta_t HOST_ENV_FLAG_META = {
    .long_name = FLAG_HOST_ENV_LONG,
    .description = "Change env variable name for --" FLAG_HOST_LONG,
    .env_variable = NULL,
    .type = FLAG_TYPE_STRING,
};

static const cli_flag_meta_t PORT_FLAG_META = {
    .short_name = FLAG_PORT_SHORT,
    .long_name = FLAG_PORT_LONG,
    .description = "Override port from URL",
    .env_variable = "CHECK_PORT",
    .type = FLAG_TYPE_STRING,
};

static const cli_flag_meta_t PORT_ENV_FLAG_META = {
    .long_name = FLAG_PORT_ENV_LONG,
    .description = "Change env variable name for --" FLAG_PORT_LONG,
    .env_variable = NULL,
    .type = FLAG_TYPE_STRING,
};

/**
 * Signal handler for SIGINT and SIGTERM.
 * Sets a flag to allow graceful shutdown.
 */
static void signal_handler(const int signum) {
  (void)signum; // unused parameter
  interrupted = 1;
}

/**
 * Setup signal handlers for graceful shutdown.
 * Handles SIGINT (Ctrl+C) and SIGTERM (docker stop).
 */
static bool setup_signal_handlers(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));

  sa.sa_handler = signal_handler;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0; // no SA_RESTART - we want EINTR on blocking calls

  if (sigaction(SIGINT, &sa, NULL) < 0) {
    return false;
  }

  if (sigaction(SIGTERM, &sa, NULL) < 0) {
    return false;
  }

  return true;
}

/**
 * Set socket timeout for both send and receive operations.
 * Prevents indefinite blocking on network operations.
 */
static bool set_socket_timeout(int sockfd, int timeout) {
  struct timeval tv;
  tv.tv_sec = timeout;
  tv.tv_usec = 0;

  // set receive timeout
  if (setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
    return false;
  }

  // set send timeout
  if (setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0) {
    return false;
  }

  return true;
}

/**
 * Check if HTTP status code is in success range (2xx).
 */
static inline bool is_success_status(const long status) {
  return status >= HTTP_STATUS_SUCCESS_MIN && status <= HTTP_STATUS_SUCCESS_MAX;
}

/**
 * Request result types - used to distinguish connection errors from HTTP
 * errors.
 */
typedef enum {
  REQUEST_SUCCESS,          // 2xx status code received
  REQUEST_ALLOCATION_ERROR, // memory allocation error
  REQUEST_SOCKET_ERROR,
  REQUEST_TIMEOUT_ERROR,
  REQUEST_DOMAIN_RESOLVING_ERROR,
  REQUEST_BAD_REQUEST_ERROR,
  REQUEST_BAD_RESPONSE_ERROR,
  REQUEST_INTERRUPTED_ERROR,
  REQUEST_TLS_ERROR, // mbedTLS-specific TLS error
  REQUEST_UNSUCCESS,
  REQUEST_UNKNOWN_ERROR,
} request_result_t;

/**
 * Connect the socket to the address, waiting at most timeout_ms.
 *
 * The connect is performed in non-blocking mode so the timeout can be
 * enforced; the socket is switched back to blocking mode before returning
 * REQUEST_SUCCESS.
 */
static request_result_t connect_socket(const int sockfd,
                                       const struct sockaddr *addr,
                                       const socklen_t addr_len,
                                       const int timeout_ms) {
  const int flags = fcntl(sockfd, F_GETFL, 0);
  if (flags < 0) {
    return REQUEST_SOCKET_ERROR;
  }

  fcntl(sockfd, F_SETFL, flags | O_NONBLOCK);

  if (connect(sockfd, addr, addr_len) < 0) {
    if (errno != EINPROGRESS) {
      return REQUEST_SOCKET_ERROR;
    }

    // wait for connection with timeout
    struct pollfd pfd = {.fd = sockfd, .events = POLLOUT};

    const int poll_result = poll(&pfd, 1, timeout_ms);
    if (poll_result < 0) {
      return (errno == EINTR && interrupted) ? REQUEST_INTERRUPTED_ERROR
                                             : REQUEST_SOCKET_ERROR;
    }

    if (poll_result == 0) {
      return REQUEST_TIMEOUT_ERROR;
    }

    // check for socket errors
    int so_error = 0;
    socklen_t len = sizeof(so_error);
    getsockopt(sockfd, SOL_SOCKET, SO_ERROR, &so_error, &len);
    if (so_error != 0) {
      return REQUEST_SOCKET_ERROR;
    }
  }

  // restore blocking mode
  fcntl(sockfd, F_SETFL, flags);

  return REQUEST_SUCCESS;
}

/**
 * Resolve the host and establish a TCP connection to it.
 *
 * The host may be an IPv4 literal, an IPv6 literal (without brackets) or a
 * hostname. IPv4 is preferred: the first IPv4 address returned by the
 * resolver is used, and only when the host has no IPv4 address is its first
 * IPv6 address used.
 *
 * On success, stores a connected socket (in blocking mode) in out_fd and
 * returns REQUEST_SUCCESS. On failure, out_fd is set to -1.
 */
static request_result_t tcp_connect(const char *host, const int port,
                                    const int connect_timeout_ms, int *out_fd) {
  *out_fd = -1;

  // check for interruption before starting
  if (interrupted) {
    return REQUEST_INTERRUPTED_ERROR;
  }

  // getaddrinfo handles numeric addresses of both families as well as
  // hostnames (thread-safe and modern); IPv4 is resolved first, IPv6 only
  // when the host has no IPv4 address
  static const int families[] = {AF_INET, AF_INET6};
  struct addrinfo *addrs = NULL;

  for (size_t i = 0; i < sizeof(families) / sizeof(families[0]); i++) {
    struct addrinfo hints;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = families[i];
    hints.ai_socktype = SOCK_STREAM; // TCP

    const int addr_info = getaddrinfo(host, NULL, &hints, &addrs);

    // check for interruption after potentially blocking call
    if (interrupted) {
      if (addr_info == 0 && addrs != NULL) {
        freeaddrinfo(addrs);
      }

      return REQUEST_INTERRUPTED_ERROR;
    }

    if (addr_info == 0 && addrs != NULL) {
      break;
    }

    addrs = NULL;
  }

  if (addrs == NULL) {
    return REQUEST_DOMAIN_RESOLVING_ERROR;
  }

  // use only the first resolved address
  struct sockaddr_storage addr;

  if (addrs->ai_addr == NULL || addrs->ai_addrlen > sizeof(addr)) {
    freeaddrinfo(addrs);

    return REQUEST_DOMAIN_RESOLVING_ERROR;
  }

  memset(&addr, 0, sizeof(addr));
  memcpy(&addr, addrs->ai_addr, addrs->ai_addrlen);

  // set the port (not resolved by getaddrinfo, to avoid number formatting)
  if (addr.ss_family == AF_INET) {
    ((struct sockaddr_in *)&addr)->sin_port = htons((uint16_t)port);
  } else if (addr.ss_family == AF_INET6) {
    ((struct sockaddr_in6 *)&addr)->sin6_port = htons((uint16_t)port);
  } else {
    freeaddrinfo(addrs);

    return REQUEST_DOMAIN_RESOLVING_ERROR; // unsupported address family
  }

  const int sockfd = socket(addr.ss_family, SOCK_STREAM, 0);
  if (sockfd < 0) {
    freeaddrinfo(addrs);

    return REQUEST_SOCKET_ERROR;
  }

  const request_result_t result =
      connect_socket(sockfd, (const struct sockaddr *)&addr, addrs->ai_addrlen,
                     connect_timeout_ms);

  if (result == REQUEST_SUCCESS) {
    *out_fd = sockfd;
  } else {
    close(sockfd);
  }

  freeaddrinfo(addrs);

  return result;
}

#ifdef WITH_TLS
/**
 * Perform HTTPS request using mbedTLS.
 * Returns REQUEST_SUCCESS for 2xx responses.
 */
static request_result_t https_request(const char *method,
                                      const http_url_parsed_t *url,
                                      const http_headers_t *headers,
                                      const int timeout,
                                      const int connect_timeout_ms) {
  char *host = malloc(url->host_len + 1);
  if (!host) {
    return REQUEST_ALLOCATION_ERROR;
  }

  memcpy(host, url->host, url->host_len);
  host[url->host_len] = '\0';

  request_result_t result = REQUEST_UNKNOWN_ERROR;

  mbedtls_ssl_context ssl;
  mbedtls_ssl_config conf;
  mbedtls_net_context server_fd;

  mbedtls_net_init(&server_fd);
  mbedtls_ssl_init(&ssl);
  mbedtls_ssl_config_init(&conf);

  // initialize PSA Crypto
  int ret = psa_crypto_init();
  if (ret != PSA_SUCCESS) {
    result = REQUEST_TLS_ERROR;

    goto cleanup;
  }

  // resolve host and establish the TCP connection (IPv4 or IPv6)
  const request_result_t connect_result =
      tcp_connect(host, url->port, connect_timeout_ms, &server_fd.fd);
  if (connect_result != REQUEST_SUCCESS) {
    result = connect_result;

    goto cleanup;
  }

  if (interrupted) {
    result = REQUEST_INTERRUPTED_ERROR;

    goto cleanup;
  }

  // set connect timeout for TLS handshake phase (socket is in blocking mode)
  struct timeval tv;
  tv.tv_sec = connect_timeout_ms / 1000;
  tv.tv_usec = (connect_timeout_ms % 1000) * 1000;
  if (setsockopt(server_fd.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0 ||
      setsockopt(server_fd.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0) {
    result = REQUEST_SOCKET_ERROR;

    goto cleanup;
  }

  // setup SSL/TLS configuration
  ret = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT);
  if (ret != 0) {
    result = REQUEST_TLS_ERROR;

    goto cleanup;
  }

  // disable certificate verification
  mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_NONE);

  ret = mbedtls_ssl_setup(&ssl, &conf);
  if (ret != 0) {
    result = REQUEST_TLS_ERROR;

    goto cleanup;
  }

  ret = mbedtls_ssl_set_hostname(&ssl, host);
  if (ret != 0) {
    result = REQUEST_TLS_ERROR;

    goto cleanup;
  }

  mbedtls_ssl_set_bio(&ssl, &server_fd, mbedtls_net_send, mbedtls_net_recv,
                      NULL);

  // perform SSL/TLS handshake (governed by connect_timeout_ms via SO_RCVTIMEO)
  while ((ret = mbedtls_ssl_handshake(&ssl)) != 0) {
    if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
      result = (interrupted) ? REQUEST_INTERRUPTED_ERROR : REQUEST_TLS_ERROR;

      goto cleanup;
    }

    if (interrupted) {
      result = REQUEST_INTERRUPTED_ERROR;

      goto cleanup;
    }
  }

  // handshake done: switch to full timeout for request/response exchange
  tv.tv_sec = timeout;
  tv.tv_usec = 0;
  if (setsockopt(server_fd.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0 ||
      setsockopt(server_fd.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0) {
    result = REQUEST_SOCKET_ERROR;

    goto cleanup;
  }

  // build HTTP request
  http_request_build_result_t request =
      http_build_request(method, url, headers);
  if (request.code != HTTP_REQUEST_BUILD_OK) {
    result = REQUEST_BAD_REQUEST_ERROR;

    goto cleanup;
  }

  // send HTTP request over SSL
  size_t total_sent = 0;
  while (total_sent < request.length) {
    if (interrupted) {
      result = REQUEST_INTERRUPTED_ERROR;
      http_free_build_request_result(&request);

      goto cleanup;
    }

    ret = mbedtls_ssl_write(
        &ssl, (const unsigned char *)(request.buffer + total_sent),
        request.length - total_sent);

    if (ret < 0) {
      if (ret == MBEDTLS_ERR_SSL_WANT_READ ||
          ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
        continue;
      }

      result = REQUEST_TLS_ERROR;
      http_free_build_request_result(&request);

      goto cleanup;
    }

    total_sent += (size_t)ret;
  }

  http_free_build_request_result(&request);

  // read at least status line
  char resp_buf[32];
  size_t total_read = 0;

  while (total_read < sizeof(resp_buf) - 1) {
    if (interrupted) {
      result = REQUEST_INTERRUPTED_ERROR;
      goto cleanup;
    }

    ret = mbedtls_ssl_read(&ssl, (unsigned char *)(resp_buf + total_read),
                           sizeof(resp_buf) - 1 - total_read);

    if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
      continue;
    }

    if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || ret == 0) {
      break; // connection closed
    }

    // TLS 1.3 sends NewSessionTicket after handshake - not an error
    if (ret == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
      if (total_read >= 12) {
        break; // we have enough data
      }
      continue; // keep reading
    }

    if (ret < 0) {
      result = REQUEST_TLS_ERROR;
      goto cleanup;
    }

    total_read += (size_t)ret;

    // check if we have enough for status line
    if (total_read >= 12) {
      resp_buf[total_read] = '\0';
      // look for end of status line
      if (strchr(resp_buf, '\n') != NULL) {
        break;
      }
    }
  }

  // ensure we got minimum data
  if (total_read < 12) {
    result = REQUEST_BAD_RESPONSE_ERROR;
    goto cleanup;
  }

  // parse status code
  const int status_code = http_get_response_status_code(resp_buf);
  if (status_code < 0) {
    result = REQUEST_BAD_RESPONSE_ERROR;

    goto cleanup;
  }

  // drain remaining data
  while (1) {
    char trash[1024];
    ret = mbedtls_ssl_read(&ssl, (unsigned char *)trash, sizeof(trash));
    if (ret <= 0 || interrupted) {
      break;
    }
  }

  result = is_success_status(status_code) ? REQUEST_SUCCESS : REQUEST_UNSUCCESS;

cleanup:
  mbedtls_ssl_close_notify(&ssl);
  mbedtls_net_free(&server_fd);
  mbedtls_ssl_free(&ssl);
  mbedtls_ssl_config_free(&conf);
  free(host);

  return result;
}
#endif

/**
 * Perform HTTP request and validate response status code.
 */
static request_result_t http_request(const char *method,
                                     const http_url_parsed_t *url,
                                     const http_headers_t *headers,
                                     const int timeout,
                                     const int connect_timeout_ms) {
  char *host = malloc(url->host_len + 1); // +1 for null terminator
  if (!host) {
    return REQUEST_ALLOCATION_ERROR;
  }

  request_result_t result = REQUEST_UNKNOWN_ERROR;

  memcpy(host, url->host, url->host_len);
  host[url->host_len] = '\0';

  // resolve host and establish the TCP connection (IPv4 or IPv6)
  int sockfd = -1;

  const request_result_t connect_result =
      tcp_connect(host, url->port, connect_timeout_ms, &sockfd);
  if (connect_result != REQUEST_SUCCESS) {
    result = connect_result;

    goto cleanup;
  }

  // configure socket timeouts to prevent hanging
  if (!set_socket_timeout(sockfd, timeout)) {
    result = REQUEST_SOCKET_ERROR;

    goto cleanup;
  }

  // check for interruption after blocking operation
  if (interrupted) {
    result = REQUEST_INTERRUPTED_ERROR;

    goto cleanup;
  }

  // build HTTP request payload
  http_request_build_result_t request =
      http_build_request(method, url, headers);
  if (request.code != HTTP_REQUEST_BUILD_OK) {
    result = REQUEST_BAD_REQUEST_ERROR;

    goto cleanup;
  }

  // send HTTP request with loop
  size_t total_sent = 0;
  while (total_sent < request.length) {
    const ssize_t sent = send(sockfd, request.buffer + total_sent,
                              request.length - total_sent, 0);
    if (sent < 0) {
      if (errno == EINTR && interrupted) {
        result = REQUEST_INTERRUPTED_ERROR;
      } else {
        result = REQUEST_SOCKET_ERROR;
      }

      http_free_build_request_result(&request);

      goto cleanup;
    }

    total_sent += (size_t)sent;
  }

  http_free_build_request_result(&request);

  // read at least status line
  char resp_buf[32];
  size_t total_read = 0;

  while (total_read < 12) {
    const ssize_t n = recv(sockfd, resp_buf + total_read,
                           sizeof(resp_buf) - 1 - total_read, 0);

    if (n < 0) {
      result = (errno == EINTR && interrupted) ? REQUEST_INTERRUPTED_ERROR
                                               : REQUEST_SOCKET_ERROR;

      goto cleanup;
    }

    if (n == 0) {
      result = REQUEST_BAD_RESPONSE_ERROR;

      goto cleanup;
    }

    total_read += (size_t)n;
  }

  resp_buf[total_read] = '\0'; // ensure null-terminated before parsing

  // parse status code
  const int status_code = http_get_response_status_code(resp_buf);
  if (status_code < 0) {
    result = REQUEST_BAD_RESPONSE_ERROR;

    goto cleanup;
  }

  { // the rest of the response is not needed, so drain the data
    shutdown(sockfd, SHUT_WR); // signal we're done

    // drain any remaining data
    char trash[1024];
    while (recv(sockfd, trash, sizeof(trash), 0) > 0) {
      if (interrupted) {
        break;
      }
    }
  }

  result = is_success_status(status_code) ? REQUEST_SUCCESS : REQUEST_UNSUCCESS;

cleanup:
  free(host);

  // always close socket to prevent fd leaks
  if (sockfd >= 0) {
    close(sockfd);
  }

  return result;
}

/**
 * Parse a port number from string with validation.
 */
static bool parse_port(const char *str, int *port) {
  if (str == NULL || *str == '\0') {
    return false;
  }

  // manual parsing for decimal digits only
  int value = 0;
  const char *p = str;

  // parse digits and accumulate value
  while (*p >= '0' && *p <= '9') {
    // check for overflow before multiplying
    if (value > (MAX_PORT / 10)) {
      return false;
    }

    value = value * 10 + (*p - '0');

    p++;
  }

  // ensure we consumed the entire string and parsed at least one digit
  if (*p != '\0' || p == str) {
    return false;
  }

  // validate port range
  if (value < MIN_PORT) {
    return false;
  }

  *port = value;

  return true;
}

/**
 * Parse a timeout value from string with validation.
 * Returns parsed timeout on success, -1 on error.
 */
static int parse_timeout(const char *str) {
  if (str == NULL || *str == '\0') {
    return -1;
  }

  int result = 0;

  for (const char *p = str; *p != '\0'; p++) {
    if (*p < '0' || *p > '9') {
      return -1;
    }

    const int digit = *p - '0';

    // проверка переполнения перед умножением
    if (result > (MAX_TIMEOUT - digit) / 10) {
      return -1;
    }

    result = result * 10 + digit;
  }

  if (result < MIN_TIMEOUT || result > MAX_TIMEOUT) {
    return -1;
  }

  return result;
}

/**
 * Parse a connect timeout value from string with validation.
 * Accepts decimal values like "0.1", "1", "1.5" (seconds).
 * Returns parsed value in milliseconds on success, -1 on error.
 */
static int parse_connect_timeout(const char *str) {
  if (str == NULL || *str == '\0') {
    return -1;
  }

  // parse integer part (seconds)
  unsigned long int_part = 0;
  const char *p = str;

  while (*p >= '0' && *p <= '9') {
    const unsigned long digit = (unsigned long)(*p - '0');
    // check before multiply: 2147482 * 1000 + 999 <= INT_MAX
    if (int_part > (2147482UL - digit) / 10UL) {
      return -1;
    }
    int_part = int_part * 10UL + digit;
    p++;
  }

  // require at least one digit before optional decimal point
  if (p == str) {
    return -1;
  }

  // parse optional fractional part
  int frac_ms = 0;

  if (*p == '.') {
    p++;
    unsigned int frac = 0;
    unsigned int divisor = 1;
    int frac_digits = 0;

    while (*p >= '0' && *p <= '9') {
      if (frac_digits < 4) { // precision up to 0.0001s = 0.1ms
        frac = frac * 10U + (unsigned int)(*p - '0');
        divisor *= 10U;
        frac_digits++;
      }

      p++;
    }

    if (frac_digits > 0) {
      frac_ms = (int)((frac * 1000U) / divisor);
    }
  }

  // must have consumed the entire string
  if (*p != '\0') {
    return -1;
  }

  const int total_ms = (int)(int_part * 1000UL + (unsigned long)frac_ms);

  if (total_ms < MIN_CONNECT_TIMEOUT_MS) {
    return -1;
  }

  return total_ms;
}

/**
 * Override target flag's env variable name if specified in env_flag.
 */
static bool override_flag_env_variable(const cli_flag_state_t *env_flag,
                                       cli_flag_state_t *target_flag) {
  if (env_flag->value_source != FLAG_VALUE_SOURCE_DEFAULT) {
    if (cli_validate_env_name(env_flag->value.string_value)) {
      target_flag->env_variable = strdup(env_flag->value.string_value);
      if (target_flag->env_variable == NULL) {
        return false;
      }

      return true;
    }
  }

  return false;
}

/**
 * Main entry point.
 */
int main(const int argc, const char *argv[]) {
  // setup signal handlers
  if (!setup_signal_handlers()) {
    fputs(ERR_FAILED_TO_SETUP_SIG_HANDLER, stderr);
    fputs(": ", stderr);
    fputs(strerror(errno), stderr);
    fputc('\n', stderr);

    return EXIT_FAILURE_CODE;
  }

  int exit_code = EXIT_FAILURE_CODE;

  // initialize variables that need to be cleaned up on exit
  cli_app_state_t *app = NULL;
  cli_args_parsing_result_t *parsing_result = NULL;
  http_headers_t *headers = http_new_headers();

  // create CLI app instance
  app = new_cli_app(&APP_META);
  if (app == NULL) {
    fputs(ERR_ALLOCATION_FAILED, stderr);

    goto cleanup;
  }

  // add flags
  const cli_flag_state_t *help_flag =
      cli_app_add_flag(app, &CLI_HELP_FLAG_META);
  cli_flag_state_t *method_flag = cli_app_add_flag(app, &METHOD_FLAG_META);
  const cli_flag_state_t *method_env_flag =
      cli_app_add_flag(app, &METHOD_ENV_FLAG_META);
  cli_flag_state_t *user_agent_flag =
      cli_app_add_flag(app, &USER_AGENT_FLAG_META);
  const cli_flag_state_t *user_agent_env_flag =
      cli_app_add_flag(app, &USER_AGENT_ENV_FLAG_META);
  cli_flag_state_t *timeout_flag = cli_app_add_flag(app, &TIMEOUT_FLAG_META);
  const cli_flag_state_t *timeout_env_flag =
      cli_app_add_flag(app, &TIMEOUT_ENV_FLAG_META);
  cli_flag_state_t *connect_timeout_flag =
      cli_app_add_flag(app, &CONNECT_TIMEOUT_FLAG_META);
  const cli_flag_state_t *connect_timeout_env_flag =
      cli_app_add_flag(app, &CONNECT_TIMEOUT_ENV_FLAG_META);
  const cli_flag_state_t *header_flag =
      cli_app_add_flag(app, &HEADER_FLAG_META);
  cli_flag_state_t *basic_auth_flag =
      cli_app_add_flag(app, &BASIC_AUTH_FLAG_META);
  const cli_flag_state_t *basic_auth_env_flag =
      cli_app_add_flag(app, &BASIC_AUTH_ENV_FLAG_META);
  cli_flag_state_t *host_flag = cli_app_add_flag(app, &HOST_FLAG_META);
  const cli_flag_state_t *host_env_flag =
      cli_app_add_flag(app, &HOST_ENV_FLAG_META);
  cli_flag_state_t *port_flag = cli_app_add_flag(app, &PORT_FLAG_META);
  const cli_flag_state_t *port_env_flag =
      cli_app_add_flag(app, &PORT_ENV_FLAG_META);

  if (!help_flag || !method_flag || !method_env_flag || !user_agent_flag ||
      !user_agent_env_flag || !timeout_flag || !timeout_env_flag ||
      !connect_timeout_flag || !connect_timeout_env_flag || !header_flag ||
      !basic_auth_flag || !basic_auth_env_flag || !host_flag ||
      !host_env_flag || !port_flag || !port_env_flag) {
    fputs(ERR_ALLOCATION_FAILED, stderr);

    goto cleanup;
  }

  // skip argv[0] by moving the pointer and decreasing argc
  const char **args = argv + 1;
  const int argn = (argc > 0) ? argc - 1 : 0;

  // first parse to get possible env variable name overrides
  parsing_result = cli_app_parse_args(app, args, argn);
  if (parsing_result == NULL) {
    fputs(ERR_ALLOCATION_FAILED, stderr);

    goto cleanup;
  }

  // check for parsing errors
  if (parsing_result->code != FLAGS_PARSING_OK) {
    fputs("Error: ", stderr);
    fputs(parsing_result->message ? parsing_result->message
                                  : ERR_UNKNOWN_PARSING_ERROR,
          stderr);
    fputc('\n', stderr);

    goto cleanup;
  }

  bool need_reparse = false;

  const struct {
    const cli_flag_state_t *env_flag;
    cli_flag_state_t *target_flag;
  } flag_pairs[] = {{method_env_flag, method_flag},
                    {user_agent_env_flag, user_agent_flag},
                    {timeout_env_flag, timeout_flag},
                    {connect_timeout_env_flag, connect_timeout_flag},
                    {basic_auth_env_flag, basic_auth_flag},
                    {host_env_flag, host_flag},
                    {port_env_flag, port_flag}};

  for (size_t i = 0; i < sizeof(flag_pairs) / sizeof(flag_pairs[0]); i++) {
    if (override_flag_env_variable(flag_pairs[i].env_flag,
                                   flag_pairs[i].target_flag)) {
      need_reparse = true;
    } else if (flag_pairs[i].env_flag->value_source !=
               FLAG_VALUE_SOURCE_DEFAULT) {
      fputs(ERR_ALLOCATION_FAILED, stderr);

      goto cleanup;
    }
  }

  // reparse args to apply the env variable name changes
  if (need_reparse) {
    free_cli_args_parsing_result(parsing_result);
    parsing_result = cli_app_parse_args(app, args, argn);
    if (parsing_result == NULL) {
      fputs(ERR_ALLOCATION_FAILED, stderr);

      goto cleanup;
    }

    // check for parsing errors again
    if (parsing_result->code != FLAGS_PARSING_OK) {
      fputs("Error: ", stderr);
      fputs(parsing_result->message ? parsing_result->message
                                    : ERR_UNKNOWN_PARSING_ERROR,
            stderr);
      fputc('\n', stderr);

      goto cleanup;
    }
  }

  // show help if requested and exit
  if (help_flag->value.bool_value) {
    char *help_text = cli_app_help(app);
    if (!help_text) {
      goto cleanup;
    }

    fputs(help_text, stderr);
    free(help_text);
    exit_code = EXIT_SUCCESS_CODE;

    goto cleanup;
  }

  // validate that URL was provided
  if (app->args.count == 0) {
    fputs(ERR_NO_URL_PROVIDED, stderr);

    goto cleanup;
  }

  // and only one URL
  if (app->args.count > 1) {
    fputs(ERR_TOO_MANY_URLS, stderr);

    goto cleanup;
  }

  const char *url_str = app->args.list[0];

  // parse and validate timeout
  int timeout_sec = parse_timeout(timeout_flag->value.string_value);
  if (timeout_sec <= 0) {
    fputs(ERR_INVALID_TIMEOUT, stderr);

    goto cleanup;
  }

  // parse and validate connect timeout
  int connect_timeout_ms =
      parse_connect_timeout(connect_timeout_flag->value.string_value);
  if (connect_timeout_ms <= 0) {
    fputs(ERR_INVALID_CONNECT_TIMEOUT, stderr);

    goto cleanup;
  }

  // validate basic auth format and append header if provided
  if (basic_auth_flag->value.string_value) {
    if (strchr(basic_auth_flag->value.string_value, ':') == NULL) {
      fputs(ERR_INVALID_BASIC_AUTH, stderr);

      goto cleanup;
    }

    http_header_t *header =
        http_new_basic_auth_header(basic_auth_flag->value.string_value);
    if (!header) {
      fputs(ERR_ALLOCATION_FAILED, stderr);

      goto cleanup;
    }

    if (!http_headers_add_header(headers, header)) {
      fputs(ERR_ALLOCATION_FAILED, stderr);

      goto cleanup;
    }
  }

  // validate user-agent and append header if provided
  if (user_agent_flag->value.string_value) {
    http_header_t *header =
        http_new_user_agent_header(user_agent_flag->value.string_value);
    if (!header) {
      fputs(ERR_ALLOCATION_FAILED, stderr);

      goto cleanup;
    }

    if (!http_headers_add_header(headers, header)) {
      fputs(ERR_ALLOCATION_FAILED, stderr);

      goto cleanup;
    }
  }

  // validate and construct custom headers
  for (size_t i = 0; i < header_flag->value.strings_value.count; i++) {
    const char *header_str = header_flag->value.strings_value.list[i];
    const size_t header_len = strlen(header_str);

    if (header_len == 0) {
      fputs(ERR_INVALID_HEADER_FORMAT, stderr);

      goto cleanup;
    }

    if (header_len >= MAX_HEADER_LEN) {
      fputs(ERR_HEADER_TOO_LONG, stderr);

      goto cleanup;
    }

    http_header_t *header = http_parse_header_string(header_str);
    if (!header) {
      fputs(ERR_INVALID_HEADER_FORMAT, stderr);

      goto cleanup;
    }

    if (!http_headers_add_header(headers, header)) {
      fputs(ERR_INVALID_HEADER_FORMAT, stderr);

      goto cleanup;
    }
  }

  // validate host override
  const char *host_override = NULL;
  size_t host_override_len = 0;
  if (host_flag->value.string_value) {
    if (strlen(host_flag->value.string_value) == 0) {
      fputs(ERR_EMPTY_HOST, stderr);

      goto cleanup;
    }

    host_override = host_flag->value.string_value;
    host_override_len = strlen(host_override);

    // accept an IPv6 literal with or without brackets ("[::1]" or "::1")
    if (host_override_len > 2 && host_override[0] == '[' &&
        host_override[host_override_len - 1] == ']') {
      host_override++;
      host_override_len -= 2;
    }
  }

  // parse and validate port override
  int port_override = -1;
  if (port_flag->value.string_value) {
    if (!parse_port(port_flag->value.string_value, &port_override)) {
      fputs(ERR_INVALID_PORT, stderr);

      goto cleanup;
    }
  }

  // check for interruption
  if (interrupted) {
    fputs(ERR_INTERRUPTED, stderr);

    goto cleanup;
  }

  // parse URL into components
  const http_url_parsing_result_t url_parsing_result = http_parse_url(url_str);
  if (url_parsing_result.code != URL_PARSING_OK) {
    switch (url_parsing_result.code) {
    case URL_PARSING_CONTAINS_CRLF:
      fputs(ERR_URL_CONTAINS_CRLF, stderr);
      break;
    case URL_PARSING_EMPTY_HOSTNAME:
      fputs(ERR_URL_EMPTY_HOSTNAME, stderr);
      break;
    case URL_PARSING_INVALID_CHARS_AFTER_PORT:
      fputs(ERR_URL_INVALID_CHARS_AFTER_PORT, stderr);
      break;
    case URL_PARSING_INVALID_IPV6_HOST:
      fputs(ERR_URL_INVALID_IPV6_HOST, stderr);
      break;
    case URL_PARSING_INVALID_PORT:
      fputs(ERR_URL_INVALID_PORT, stderr);
      break;
    default:
      fputs(ERR_URL_PARSING_FAILED, stderr);
      break;
    }

    goto cleanup;
  }

  // craft final URL components with overrides applied
  const http_url_parsed_t parsed_url = url_parsing_result.parsed;
  const http_url_parsed_t url = {
      .proto = parsed_url.proto,
      .host = host_override
                  ? host_override
                  : parsed_url.host, // apply host override if provided
      .host_len = host_override
                      ? host_override_len
                      : parsed_url.host_len, // apply host override if provided
      .port = port_override > 0
                  ? port_override
                  : parsed_url.port, // apply port override if provided
      .path = parsed_url.path,
      .path_len = parsed_url.path_len,
  };

#ifndef WITH_TLS
  // if TLS is requested but not supported, error out
  if (url.proto != PROTO_HTTP) {
    fputs(ERR_HTTPS_NOT_SUPPORTED, stderr);

    goto cleanup;
  }
#endif

  // execute HTTP/HTTPS request and return result
  request_result_t result;

#ifdef WITH_TLS
  if (url.proto == PROTO_HTTPS) {
    // explicit HTTPS
    result = https_request(method_flag->value.string_value, &url, headers,
                           timeout_sec, connect_timeout_ms);
  } else if (url.proto == PROTO_HTTP) {
    // explicit HTTP
    result = http_request(method_flag->value.string_value, &url, headers,
                          timeout_sec, connect_timeout_ms);
  } else {
    // auto-detect: try HTTPS first with port 443, fallback to HTTP with port 80
    http_url_parsed_t https_url = url;

    // set HTTPS default port (443) if no port was specified/overridden
    if (port_override == -1 && parsed_url.port == 0) {
      https_url.port = 443;
    }

    result = https_request(method_flag->value.string_value, &https_url, headers,
                           timeout_sec, connect_timeout_ms);

    // fallback to HTTP only on connection/TLS errors (not HTTP status errors)
    if (result == REQUEST_SOCKET_ERROR || result == REQUEST_TLS_ERROR ||
        result == REQUEST_TIMEOUT_ERROR ||
        result == REQUEST_DOMAIN_RESOLVING_ERROR) {

      http_url_parsed_t http_url = url;

      // set HTTP default port (80) if no port was specified/overridden
      if (port_override == -1 && parsed_url.port == 0) {
        http_url.port = 80;
      }

      result = http_request(method_flag->value.string_value, &http_url, headers,
                            timeout_sec, connect_timeout_ms);
    }
  }
#else
  result = http_request(method_flag->value.string_value, &url, headers,
                        timeout_sec, connect_timeout_ms);
#endif

  switch (result) {
  case REQUEST_SUCCESS:
    // all good
    break;
  case REQUEST_ALLOCATION_ERROR:
    fputs(ERR_ALLOCATION_FAILED, stderr);
    break;
  case REQUEST_SOCKET_ERROR:
    fputs(ERR_SOCKET_ERROR, stderr);
    break;
  case REQUEST_TIMEOUT_ERROR:
    fputs(ERR_TIMEOUT, stderr);
    break;
  case REQUEST_DOMAIN_RESOLVING_ERROR:
    fputs(ERR_DOMAIN_RESOLVING_ERROR, stderr);
    break;
  case REQUEST_BAD_REQUEST_ERROR:
    fputs(ERR_BAD_REQUEST_ERROR, stderr);
    break;
  case REQUEST_BAD_RESPONSE_ERROR:
    fputs(ERR_BAD_RESPONSE_ERROR, stderr);
    break;
  case REQUEST_INTERRUPTED_ERROR:
    fputs(ERR_INTERRUPTED, stderr);
    break;
  case REQUEST_TLS_ERROR:
    fputs(ERR_TLS_ERROR, stderr);
    break;
  case REQUEST_UNSUCCESS:
    fputs(ERR_REQUEST_UNSUCCESS, stderr);
    break;
  default:
    fputs(ERR_UNKNOWN_ERROR, stderr);
    break;
  }

  exit_code =
      (result == REQUEST_SUCCESS) ? EXIT_SUCCESS_CODE : EXIT_FAILURE_CODE;

cleanup:
  http_free_headers(headers);
  free_cli_args_parsing_result(parsing_result);
  free_cli_app(app);

  return exit_code;
}
