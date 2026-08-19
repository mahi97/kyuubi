/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.apache.kyuubi.events

import org.apache.kyuubi.KyuubiFunSuite
import org.apache.kyuubi.server.admin.AdminAuditLogger

class KyuubiAdminAuditEventSuite extends KyuubiFunSuite {

  test("admin audit event is a structured KyuubiEvent") {
    val event = KyuubiAdminAuditEvent(
      user = "alice",
      action = "CLOSE_SESSION",
      resourceType = "SESSION",
      resourceId = "sid-1",
      targetOwner = "bob",
      ipAddress = "127.0.0.1",
      result = KyuubiAdminAuditEvent.SUCCESS,
      message = "ok")
    assert(event.eventType === "kyuubi_admin_audit")
    assert(event.partitions.exists(_._1 == "day"))
    val json = event.toJson
    assert(json.contains("alice"))
    assert(json.contains("CLOSE_SESSION"))
    assert(json.contains("SESSION"))
    assert(json.contains("sid-1"))
    assert(json.contains("bob"))
    assert(json.contains("SUCCESS"))
    val restored = JsonProtocol.jsonToEvent(json, classOf[KyuubiAdminAuditEvent])
    assert(restored.isInstanceOf[KyuubiAdminAuditEvent])
    val typed = restored.asInstanceOf[KyuubiAdminAuditEvent]
    assert(typed.user === "alice")
    assert(typed.targetOwner === "bob")
    assert(typed.result === KyuubiAdminAuditEvent.SUCCESS)
  }

  test("AdminAuditLogger posts to EventBus") {
    var seen: KyuubiAdminAuditEvent = null
    EventBus.register[KyuubiAdminAuditEvent](new handler.EventHandler[KyuubiAdminAuditEvent] {
      override def apply(event: KyuubiAdminAuditEvent): Unit = seen = event
    })
    val posted = AdminAuditLogger.audit(
      user = "carol",
      action = "LIST_SESSIONS",
      resourceType = "SESSION",
      result = KyuubiAdminAuditEvent.DENIED,
      message = "not allowed")
    assert(posted.user === "carol")
    assert(seen != null)
    assert(seen.user === "carol")
    assert(seen.result === KyuubiAdminAuditEvent.DENIED)
  }
}
