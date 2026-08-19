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

package org.apache.kyuubi.server.api.v1

import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import javax.ws.rs.client.Entity
import javax.ws.rs.core.{GenericType, MediaType}

import scala.collection.JavaConverters._

import com.unboundid.ldap.sdk.Entry

import org.apache.kyuubi.{KyuubiFunSuite, RestFrontendTestHelper, Utils}
import org.apache.kyuubi.client.api.v1.dto._
import org.apache.kyuubi.config.KyuubiConf
import org.apache.kyuubi.config.KyuubiConf._
import org.apache.kyuubi.events.{EventBus, KyuubiAdminAuditEvent}
import org.apache.kyuubi.events.handler.EventHandler
import org.apache.kyuubi.operation.{ExecuteStatement, OperationState}
import org.apache.kyuubi.server.http.util.HttpAuthUtils
import org.apache.kyuubi.server.http.util.HttpAuthUtils.AUTHORIZATION_HEADER
import org.apache.kyuubi.service.authentication.AnonymousAuthenticationProviderImpl
import org.apache.kyuubi.service.authentication.WithLdapServer
import org.apache.kyuubi.shaded.hive.service.rpc.thrift.TProtocolVersion.HIVE_CLI_SERVICE_PROTOCOL_V2

class SuperAdminResourceSuite extends KyuubiFunSuite
  with RestFrontendTestHelper with WithLdapServer {

  override protected val ldapBaseDn: Array[String] = Array("dc=example,dc=com")

  private val capturedAudits = new CopyOnWriteArrayList[KyuubiAdminAuditEvent]()

  override protected lazy val conf: KyuubiConf = KyuubiConf()
    .set(AUTHENTICATION_METHOD, Seq("CUSTOM"))
    .set(AUTHENTICATION_CUSTOM_CLASS, classOf[AnonymousAuthenticationProviderImpl].getName)
    .set(SERVER_ADMINISTRATORS, Set("explicit-admin"))
    .set(SERVER_ADMIN_USERS, Set("admin-users-name"))
    .set(SERVER_ADMIN_GROUPS, Set("group1"))
    .set(SERVER_ADMIN_LDAP_ENABLED, true)
    .set(SERVER_ADMIN_LDAP_GROUP_SEARCH_BASE, "ou=Groups,dc=example,dc=com")
    .set(SERVER_ADMIN_LDAP_GROUP_CLASS_KEY, "groupOfNames")
    .set(SERVER_ADMIN_LDAP_GROUP_MEMBERSHIP_KEY, "member")
    .set(SERVER_ADMIN_CACHE_TTL, 60000L)
    .set(AUTHENTICATION_LDAP_URL, ldapUrl)
    .set(AUTHENTICATION_LDAP_BASE_DN, "dc=example,dc=com")
    .set(AUTHENTICATION_LDAP_USER_DN_PATTERN, "uid=%s,ou=People,dc=example,dc=com")
    .set(AUTHENTICATION_LDAP_GROUP_DN_PATTERN, "uid=%s,ou=Groups,dc=example,dc=com")
    .set(AUTHENTICATION_LDAP_BIND_USER, "uid=user1,ou=People,dc=example,dc=com")
    .set(AUTHENTICATION_LDAP_BIND_PASSWORD, "user1")
    .set(AUTHENTICATION_LDAP_GUID_KEY, "uid")

  override def beforeAll(): Unit = {
    super.beforeAll()
    ldapServer.add(new Entry(
      "dn: dc=example,dc=com",
      "dc: example",
      "objectClass: top",
      "objectClass: domain"))
    applyLDIF("ldap/example.com.ldif")
    EventBus.register[KyuubiAdminAuditEvent](new EventHandler[KyuubiAdminAuditEvent] {
      override def apply(event: KyuubiAdminAuditEvent): Unit = capturedAudits.add(event)
      override def close(): Unit = {}
    })
  }

  override def afterEach(): Unit = {
    capturedAudits.clear()
    super.afterEach()
  }

  private def auth(user: String): String = HttpAuthUtils.basicAuthorizationHeader(user)

  private def openSession(user: String): String = {
    fe.be.openSession(
      HIVE_CLI_SERVICE_PROTOCOL_V2,
      user,
      "password",
      "localhost",
      Map("testConfig" -> "testValue")).identifier.toString
  }

  test("explicit admin can list sessions of all users") {
    openSession("victim")
    val response = webTarget.path("api/v1/admin/sessions").request()
      .header(AUTHORIZATION_HEADER, auth("explicit-admin"))
      .get()
    assert(response.getStatus === 200)
    val sessions = response.readEntity(new GenericType[Seq[SessionData]]() {})
    assert(sessions.exists(_.getUser == "victim"))
  }

  test("admin.users config grants the same visibility") {
    openSession("victim")
    val response = webTarget.path("api/v1/admin/sessions").request()
      .header(AUTHORIZATION_HEADER, auth("admin-users-name"))
      .get()
    assert(response.getStatus === 200)
    val sessions = response.readEntity(new GenericType[Seq[SessionData]]() {})
    assert(sessions.exists(_.getUser == "victim"))
  }

  test("LDAP group admin can list sessions of all users") {
    openSession("victim")
    val response = webTarget.path("api/v1/admin/sessions").request()
      .header(AUTHORIZATION_HEADER, auth("user1"))
      .get()
    assert(response.getStatus === 200)
    val sessions = response.readEntity(new GenericType[Seq[SessionData]]() {})
    assert(sessions.exists(_.getUser == "victim"))
  }

  test("non-admin is denied listing all sessions via AdminResource") {
    openSession("victim")
    val response = webTarget.path("api/v1/admin/sessions").request()
      .header(AUTHORIZATION_HEADER, auth("user2"))
      .get()
    assert(response.getStatus === 403)
    assert(capturedAudits.asScala.exists { e =>
      e.action == "LIST_SESSIONS" && e.result == KyuubiAdminAuditEvent.DENIED && e.user == "user2"
    })
  }

  test("direct REST close of another user session is denied for non-admin") {
    val handle = openSession("victim")
    val adminPath = webTarget.path(s"api/v1/admin/sessions/$handle").request()
      .header(AUTHORIZATION_HEADER, auth("user2"))
      .delete()
    assert(adminPath.getStatus === 403)

    val userPath = webTarget.path(s"api/v1/sessions/$handle").request()
      .header(AUTHORIZATION_HEADER, auth("user2"))
      .delete()
    assert(userPath.getStatus === 403)
  }

  test("LDAP group admin can close another user's session") {
    val handle = openSession("victim")
    val response = webTarget.path(s"api/v1/admin/sessions/$handle").request()
      .header(AUTHORIZATION_HEADER, auth("user1"))
      .delete()
    assert(response.getStatus === 200)
    assert(capturedAudits.asScala.exists { e =>
      e.action == "CLOSE_SESSION" &&
      e.result == KyuubiAdminAuditEvent.SUCCESS &&
      e.user == "user1" &&
      e.targetOwner == "victim"
    })
  }

  test("invalid session id returns 404 for admin") {
    val missing = UUID.randomUUID().toString
    val response = webTarget.path(s"api/v1/admin/sessions/$missing").request()
      .header(AUTHORIZATION_HEADER, auth("explicit-admin"))
      .delete()
    assert(response.getStatus === 404)
    assert(capturedAudits.asScala.exists { e =>
      e.action == "CLOSE_SESSION" && e.result == KyuubiAdminAuditEvent.NOT_FOUND
    })
  }

  test("admin can list and cancel another user's operation") {
    val sessionHandle = fe.be.openSession(
      HIVE_CLI_SERVICE_PROTOCOL_V2,
      "victim",
      "password",
      "localhost",
      Map.empty)
    val session = fe.be.sessionManager.getSession(sessionHandle)
    val operation = new ExecuteStatement(session, "show tables", Map.empty, true, 3000)
    operation.setState(OperationState.RUNNING)
    fe.be.sessionManager.operationManager.addOperation(operation)
    val opId = operation.getHandle.identifier.toString

    val list = webTarget.path("api/v1/admin/operations").request()
      .header(AUTHORIZATION_HEADER, auth("user1"))
      .get()
    assert(list.getStatus === 200)
    val operations = list.readEntity(new GenericType[Seq[OperationData]]() {})
    assert(operations.exists(_.getIdentifier == opId))

    val denied = webTarget.path(s"api/v1/admin/operations/$opId").request()
      .header(AUTHORIZATION_HEADER, auth("user2"))
      .delete()
    assert(denied.getStatus === 403)

    val closed = webTarget.path(s"api/v1/admin/operations/$opId").request()
      .header(AUTHORIZATION_HEADER, auth("user1"))
      .delete()
    assert(closed.getStatus === 200)
  }

  test("invalid operation id returns 404 for admin") {
    val missing = UUID.randomUUID().toString
    val response = webTarget.path(s"api/v1/admin/operations/$missing").request()
      .header(AUTHORIZATION_HEADER, auth("explicit-admin"))
      .delete()
    assert(response.getStatus === 404)
  }

  test("non-admin cannot cancel another user's operation via OperationsResource") {
    val sessionHandle = fe.be.openSession(
      HIVE_CLI_SERVICE_PROTOCOL_V2,
      "victim",
      "password",
      "localhost",
      Map.empty)
    val session = fe.be.sessionManager.getSession(sessionHandle)
    val operation = new ExecuteStatement(session, "show tables", Map.empty, true, 3000)
    operation.setState(OperationState.RUNNING)
    fe.be.sessionManager.operationManager.addOperation(operation)
    val opId = operation.getHandle.identifier.toString
    val response = webTarget.path(s"api/v1/operations/$opId")
      .request(MediaType.APPLICATION_JSON_TYPE)
      .header(AUTHORIZATION_HEADER, auth("user2"))
      .put(Entity.entity(new OpActionRequest("cancel"), MediaType.APPLICATION_JSON_TYPE))
    assert(response.getStatus === 403)
  }

  test("process owner remains administrator") {
    val response = webTarget.path("api/v1/admin/sessions").request()
      .header(AUTHORIZATION_HEADER, auth(Utils.currentUser))
      .get()
    assert(response.getStatus === 200)
  }

  test("unauthenticated request cannot reach admin endpoints") {
    val response = webTarget.path("api/v1/admin/sessions").request().get()
    assert(response.getStatus === 401)
  }

  test("admin can list all users engines when allUsers=true") {
    val response = webTarget.path("api/v1/admin/engine")
      .queryParam("type", "SPARK_SQL")
      .queryParam("allUsers", "true")
      .request()
      .header(AUTHORIZATION_HEADER, auth("user1"))
      .get()
    assert(response.getStatus === 200)
  }

  test("non-admin cannot list all users engines") {
    val response = webTarget.path("api/v1/admin/engine")
      .queryParam("type", "SPARK_SQL")
      .queryParam("allUsers", "true")
      .request()
      .header(AUTHORIZATION_HEADER, auth("user2"))
      .get()
    assert(response.getStatus === 403)
  }
}
