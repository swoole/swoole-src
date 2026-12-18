<?php
namespace Swoole\Thread {
    #ifdef SW_THREAD
    final class Barrier {
        public function __construct(int $count) {}
        public function wait(): void {}
    }
    #endif
}
