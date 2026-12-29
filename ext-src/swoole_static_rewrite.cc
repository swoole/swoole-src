/*
  +----------------------------------------------------------------------+
  | Swoole                                                               |
  +----------------------------------------------------------------------+
  | This source file is subject to version 2.0 of the Apache license,    |
  | that is bundled with this package in the file LICENSE, and is        |
  | available through the world-wide-web at the following url:           |
  | http://www.apache.org/licenses/LICENSE-2.0.html                      |
  | If you did not receive a copy of the Apache2.0 license and are unable|
  | to obtain it through the world-wide-web, please send a note to       |
  | license@swoole.com so we can mail you a copy immediately.            |
  +----------------------------------------------------------------------+
  | Author: Tianfeng Han  <rango@swoole.com>                             |
  +----------------------------------------------------------------------+
*/

#ifdef SW_USE_PCRE2_STATIC_REWRITE
#include <php.h>
#include <ext/pcre/php_pcre.h>

#include "swoole_static_handler.h"

#include <regex>

namespace swoole {
namespace http_server {
namespace static_rewrite {

struct Pattern {
    std::unique_ptr<pcre2_code, decltype(&pcre2_code_free)> code{nullptr, pcre2_code_free};
};

namespace {
constexpr uint32_t rewrite_match_limit = 100000;
constexpr uint32_t rewrite_depth_limit = 4096;
constexpr uint32_t rewrite_heap_limit_kib = 2048;
constexpr uint32_t rewrite_work_limit = 512 * 1024;
constexpr size_t rewrite_output_limit = SW_HTTP_HEADER_MAX_SIZE;
constexpr int stop_rewrite_callout = -1000;

// The same work counter covers all rules, search positions and replacements for one request.
struct RewriteMatch {
    std::unique_ptr<pcre2_match_context, decltype(&pcre2_match_context_free)> context{nullptr,
                                                                                      pcre2_match_context_free};
    std::unique_ptr<pcre2_match_data, decltype(&pcre2_match_data_free)> data{nullptr, pcre2_match_data_free};
    uint32_t &work;

    explicit RewriteMatch(uint32_t &work) : work(work) {}

    bool consume(size_t amount = 1) {
        if (amount > rewrite_work_limit - work) {
            return false;
        }
        work += amount;
        return true;
    }

    bool init() {
        context.reset(pcre2_match_context_create(nullptr));
        // The replacement syntax can address captures 0 through 99.
        data.reset(pcre2_match_data_create(100, nullptr));
        if (!context || !data) {
            return false;
        }
        pcre2_set_match_limit(context.get(), rewrite_match_limit);
        pcre2_set_depth_limit(context.get(), rewrite_depth_limit);
        pcre2_set_heap_limit(context.get(), rewrite_heap_limit_kib);
        pcre2_set_callout(
            context.get(),
            [](pcre2_callout_block *, void *arg) {
                return static_cast<RewriteMatch *>(arg)->consume() ? 0 : stop_rewrite_callout;
            },
            this);
        return true;
    }
};

static std::string normalize_rewrite_pattern(const std::string &pattern) {
    std::string result;
    result.reserve(pattern.size());
    for (size_t i = 0; i < pattern.size(); ++i) {
        char ch = pattern[i];
        if (ch == '\\' && i + 1 < pattern.size()) {
            ch = pattern[++i];
            // ECMAScript treats the other escaped letters as literal characters.
            if (ch == 'v') {
                result += "\\x0b";
                continue;
            }
            if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')) || strchr("bBcdDfnrsStuwWx", ch)) {
                result += '\\';
            }
        }
        result += ch;
    }
    return result;
}

static bool append_rewrite(std::string &out, const std::string &source, size_t offset, size_t length) {
    if (length > rewrite_output_limit - out.size()) {
        return false;
    }
    out.append(source, offset, length);
    return true;
}

// Keep the std::regex_replace format, including the prefix since the previous match.
static bool append_replacement(std::string &out,
                               const std::string &replacement,
                               const std::string &url,
                               size_t previous_end,
                               const PCRE2_SIZE *matches,
                               uint32_t capture_count) {
    size_t pos = 0;
    while (pos < replacement.size()) {
        const size_t dollar = replacement.find('$', pos);
        if (dollar == std::string::npos) {
            return append_rewrite(out, replacement, pos, replacement.size() - pos);
        }
        if (!append_rewrite(out, replacement, pos, dollar - pos)) {
            return false;
        }

        pos = dollar + 1;
        size_t group = 0;
        const char next = pos < replacement.size() ? replacement[pos] : '\0';
        switch (next) {
        case '`':
            if (!append_rewrite(out, url, previous_end, matches[0] - previous_end)) {
                return false;
            }
            ++pos;
            continue;
        case '\'':
            if (!append_rewrite(out, url, matches[1], url.size() - matches[1])) {
                return false;
            }
            ++pos;
            continue;
        case '&':
            ++pos;
            break;
        default:
            if (next < '0' || next > '9') {
                if (!append_rewrite(out, replacement, dollar, 1)) {
                    return false;
                }
                pos += next == '$';
                continue;
            }
            group = replacement[pos++] - '0';
            if (pos < replacement.size() && replacement[pos] >= '0' && replacement[pos] <= '9') {
                group = group * 10 + replacement[pos++] - '0';
            }
            break;
        }
        if (group < capture_count && matches[group * 2] != PCRE2_UNSET &&
            !append_rewrite(out, url, matches[group * 2], matches[group * 2 + 1] - matches[group * 2])) {
            return false;
        }
    }
    return true;
}

}  // namespace

Result replace(const Pattern &pattern,
               const std::string &url,
               const std::string &replacement,
               uint32_t &work,
               std::string &rewritten) {
    RewriteMatch match(work);
    if (!match.init()) {
        return Result::LIMIT_EXCEEDED;
    }
    size_t offset = 0;
    size_t previous_end = 0;
    uint32_t options = 0;
    bool found = false;
    for (;;) {
        if (!match.consume()) {
            return Result::LIMIT_EXCEEDED;
        }
        const int result = pcre2_match(pattern.code.get(),
                                       reinterpret_cast<PCRE2_SPTR>(url.data()),
                                       url.size(),
                                       offset,
                                       options,
                                       match.data.get(),
                                       match.context.get());
        if (result == PCRE2_ERROR_NOMATCH) {
            if (options == 0) {
                if (!found) {
                    return Result::NO_MATCH;
                }
                break;
            }
            // After an empty match, try a nonempty match at the same offset before advancing.
            ++offset;
            options = 0;
            continue;
        }
        if (result < 0) {
            return Result::LIMIT_EXCEEDED;
        }
        found = true;
        const auto *matches = pcre2_get_ovector_pointer(match.data.get());
        const uint32_t capture_count = result == 0 ? pcre2_get_ovector_count(match.data.get()) : result;
        if (!match.consume(replacement.size()) ||
            !append_rewrite(rewritten, url, previous_end, matches[0] - previous_end) ||
            !append_replacement(rewritten, replacement, url, previous_end, matches, capture_count)) {
            return Result::LIMIT_EXCEEDED;
        }
        offset = previous_end = matches[1];
        if (offset == matches[0]) {
            if (offset == url.size()) {
                break;
            }
            options = PCRE2_NOTEMPTY_ATSTART | PCRE2_ANCHORED;
        } else {
            options = 0;
        }
    }
    return append_rewrite(rewritten, url, previous_end, url.size() - previous_end) ? Result::MATCH
                                                                                   : Result::LIMIT_EXCEEDED;
}

void PatternDeleter::operator()(const Pattern *pattern) const {
    delete pattern;
}

PatternPtr compile(const std::string &expression) {
    // Keep the original configuration grammar. In particular, do not accept PCRE2-only directives.
    try {
        const std::regex validation(expression);
    } catch (const std::regex_error &) {
        return {};
    }

    const auto normalized = normalize_rewrite_pattern(expression);
    const uint32_t flags = PCRE2_ALT_BSUX | PCRE2_ALLOW_EMPTY_CLASS | PCRE2_DOLLAR_ENDONLY | PCRE2_MATCH_UNSET_BACKREF |
                           PCRE2_NEVER_UTF | PCRE2_NEVER_UCP | PCRE2_AUTO_CALLOUT | PCRE2_NO_START_OPTIMIZE;
    std::unique_ptr<pcre2_compile_context, decltype(&pcre2_compile_context_free)> context(
        pcre2_compile_context_create(nullptr), pcre2_compile_context_free);
    if (!context) {
        return {};
    }
    pcre2_set_newline(context.get(), PCRE2_NEWLINE_ANYCRLF);

    int error;
    PCRE2_SIZE error_offset;
    auto pattern = std::make_unique<Pattern>();
    pattern->code.reset(pcre2_compile(reinterpret_cast<PCRE2_SPTR>(normalized.data()),
                                      normalized.size(),
                                      flags,
                                      &error,
                                      &error_offset,
                                      context.get()));
    return pattern->code ? PatternPtr(pattern.release()) : PatternPtr{};
}

}  // namespace static_rewrite
}  // namespace http_server
}  // namespace swoole
#endif
