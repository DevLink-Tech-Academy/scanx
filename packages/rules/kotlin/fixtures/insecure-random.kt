import kotlin.random.Random

class InsecureRandom {
    fun generateOtp(): Int {
        return Random.nextInt(1000000) // expect-finding: kt.insecure-random covers: kotlin.random.Random
    }

    // Hardened: a non-security use.
    fun rollDice(): Int {
        return Random.nextInt(6)
    }

    // Depth: java.util.Random and Math.random.
    fun resetToken(): Long {
        return Random(System.nanoTime()).nextLong() // expect-finding: kt.insecure-random covers: java.util.Random
    }

    fun sessionId(): Double {
        return Math.random() // expect-finding: kt.insecure-random covers: Math.random
    }

    // Hardened: a non-security use.
    fun shuffleSeed(): Double {
        return Math.random()
    }
}
