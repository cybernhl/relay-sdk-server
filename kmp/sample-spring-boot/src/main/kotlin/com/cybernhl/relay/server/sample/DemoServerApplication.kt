package com.cybernhl.relay.server.sample

import org.springframework.boot.autoconfigure.SpringBootApplication
import org.springframework.boot.runApplication

/** Demo Spring Boot app: provide callbacks, the starter wires the rest. */
@SpringBootApplication
class DemoServerApplication

fun main(args: Array<String>) {
    runApplication<DemoServerApplication>(*args)
}
