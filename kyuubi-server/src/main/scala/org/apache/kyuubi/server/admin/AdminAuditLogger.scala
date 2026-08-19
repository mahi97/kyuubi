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

package org.apache.kyuubi.server.admin

import org.apache.kyuubi.Logging
import org.apache.kyuubi.events.{EventBus, KyuubiAdminAuditEvent}

/**
 * Writes structured admin audit records to SLF4J and the Kyuubi event bus.
 *
 * Use a dedicated logger name so operators can route admin audit lines
 * independently of other server logs.
 */
object AdminAuditLogger extends Logging {

  def audit(
      user: String,
      action: String,
      resourceType: String,
      resourceId: String = "",
      targetOwner: String = "",
      ipAddress: String = "",
      result: String,
      message: String = ""): KyuubiAdminAuditEvent = {
    val event = KyuubiAdminAuditEvent(
      user = user,
      action = action,
      resourceType = resourceType,
      resourceId = resourceId,
      targetOwner = targetOwner,
      ipAddress = ipAddress,
      result = result,
      message = message)
    info(
      s"user=$user\taction=$action\tresourceType=$resourceType" +
        s"\tresourceId=$resourceId\ttargetOwner=$targetOwner" +
        s"\tip=$ipAddress\tresult=$result\tmessage=$message" +
        s"\teventTime=${event.eventTime}")
    EventBus.post(event)
    event
  }
}
