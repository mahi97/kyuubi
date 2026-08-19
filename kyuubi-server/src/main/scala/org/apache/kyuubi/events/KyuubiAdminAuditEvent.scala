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

import org.apache.kyuubi.Utils

/**
 * Structured audit record for super-admin actions.
 *
 * Posted to [[EventBus]] so existing JSON/Kafka/custom server event loggers
 * persist it without a parallel audit pipeline.
 *
 * @param user authenticated actor
 * @param action operation name, for example `CLOSE_SESSION`
 * @param resourceType target kind, for example `SESSION`
 * @param resourceId target identifier when available
 * @param targetOwner owner of the target resource when known
 * @param ipAddress client address of the actor
 * @param result `SUCCESS`, `DENIED`, `NOT_FOUND` or `ERROR`
 * @param message optional detail
 * @param eventTime epoch millis when the action was recorded
 */
case class KyuubiAdminAuditEvent(
    user: String,
    action: String,
    resourceType: String,
    resourceId: String,
    targetOwner: String,
    ipAddress: String,
    result: String,
    message: String,
    eventTime: Long) extends KyuubiEvent {

  override def partitions: Seq[(String, String)] =
    ("day", Utils.getDateFromTimestamp(eventTime)) :: Nil
}

object KyuubiAdminAuditEvent {
  val SUCCESS = "SUCCESS"
  val DENIED = "DENIED"
  val NOT_FOUND = "NOT_FOUND"
  val ERROR = "ERROR"

  def apply(
      user: String,
      action: String,
      resourceType: String,
      resourceId: String = "",
      targetOwner: String = "",
      ipAddress: String = "",
      result: String,
      message: String = ""): KyuubiAdminAuditEvent = {
    KyuubiAdminAuditEvent(
      user,
      action,
      resourceType,
      Option(resourceId).getOrElse(""),
      Option(targetOwner).getOrElse(""),
      Option(ipAddress).getOrElse(""),
      result,
      Option(message).getOrElse(""),
      System.currentTimeMillis())
  }
}
