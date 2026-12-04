package io.github.quditmind.pathos.service

import com.intellij.notification.NotificationType
import com.intellij.testFramework.fixtures.BasePlatformTestCase

/**
 * A repeated error (for example a rejected token on every automatic refresh)
 * replaces the earlier balloon instead of stacking identical ones; found by the
 * UI test in a real IDE.
 */
class PathosNotificationTest : BasePlatformTestCase() {
    fun testRepeatedMessageReplacesEarlierNotification() {
        val service = PathosProjectService.getInstance(project)
        val first = service.notify("PATHOS rejected the API token.", NotificationType.ERROR)
        val second = service.notify("PATHOS rejected the API token.", NotificationType.ERROR)
        assertTrue(first.isExpired)
        assertFalse(second.isExpired)
        second.expire()
    }

    fun testDifferentMessagesOrTypesAreKept() {
        val service = PathosProjectService.getInstance(project)
        val a = service.notify("Status changed.", NotificationType.INFORMATION)
        val b = service.notify("Review requested.", NotificationType.INFORMATION)
        val c = service.notify("Status changed.", NotificationType.ERROR)
        assertFalse(a.isExpired)
        assertFalse(b.isExpired)
        assertFalse(c.isExpired)
        listOf(a, b, c).forEach { it.expire() }
    }
}
