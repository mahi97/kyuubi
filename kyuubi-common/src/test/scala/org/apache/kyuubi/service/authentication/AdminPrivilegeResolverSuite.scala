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

package org.apache.kyuubi.service.authentication

import org.mockito.ArgumentMatchers.{any, anyString}
import org.mockito.Mockito.{never, times, verify, when}
import org.scalatestplus.mockito.MockitoSugar.mock

import org.apache.kyuubi.{KyuubiFunSuite, Utils}
import org.apache.kyuubi.config.KyuubiConf
import org.apache.kyuubi.config.KyuubiConf._
import org.apache.kyuubi.service.authentication.ldap.LdapAdminGroupSearch
import org.apache.kyuubi.service.authentication.ldap.LdapAdminGroupSearchException

class AdminPrivilegeResolverSuite extends KyuubiFunSuite {

  private def secureConf(): KyuubiConf = {
    KyuubiConf(false)
      .set(AUTHENTICATION_METHOD, Seq("LDAP"))
      .set(SERVER_ADMINISTRATORS, Set("explicit-admin"))
      .set(SERVER_ADMIN_USERS, Set("admin-users-name"))
      .set(SERVER_ADMIN_GROUPS, Set("kyuubi-admins"))
      .set(SERVER_ADMIN_LDAP_ENABLED, true)
      .set(SERVER_ADMIN_CACHE_TTL, 60000L)
  }

  test("NONE authentication treats everyone as administrator") {
    val conf = KyuubiConf(false).set(AUTHENTICATION_METHOD, Seq("NONE"))
    val resolver = AdminPrivilegeResolver(conf)
    assert(resolver.securityEnabled === false)
    assert(resolver.isAdministrator("anyone"))
    assert(resolver.isAdministrator("explicit-admin"))
  }

  test("explicit administrators from kyuubi.server.administrators") {
    val resolver = new AdminPrivilegeResolver(secureConf(), securityEnabled = true)
    assert(resolver.isAdministrator("explicit-admin"))
    assert(!resolver.isAdministrator("random-user"))
  }

  test("explicit administrators from kyuubi.server.admin.users") {
    val resolver = new AdminPrivilegeResolver(secureConf(), securityEnabled = true)
    assert(resolver.isAdministrator("admin-users-name"))
  }

  test("union of administrators and admin.users") {
    val resolver = new AdminPrivilegeResolver(secureConf(), securityEnabled = true)
    assert(resolver.isAdministrator("explicit-admin"))
    assert(resolver.isAdministrator("admin-users-name"))
  }

  test("process owner is always an administrator") {
    val resolver = new AdminPrivilegeResolver(secureConf(), securityEnabled = true)
    assert(resolver.isAdministrator(Utils.currentUser))
  }

  test("null or empty user is never an administrator when security is on") {
    val resolver = new AdminPrivilegeResolver(secureConf(), securityEnabled = true)
    assert(!resolver.isAdministrator(null))
    assert(!resolver.isAdministrator(""))
  }

  test("LDAP group membership grants administrator") {
    val search = mock[LdapAdminGroupSearch]
    when(search.isMemberOfAnyGroup("ldap-admin", Set("kyuubi-admins"))).thenReturn(true)
    val resolver = new AdminPrivilegeResolver(secureConf(), securityEnabled = true, Some(search))
    assert(resolver.isAdministrator("ldap-admin"))
    verify(search, times(1)).isMemberOfAnyGroup("ldap-admin", Set("kyuubi-admins"))
  }

  test("user in both username list and LDAP group is administrator") {
    val search = mock[LdapAdminGroupSearch]
    val resolver = new AdminPrivilegeResolver(secureConf(), securityEnabled = true, Some(search))
    assert(resolver.isAdministrator("explicit-admin"))
    verify(search, never()).isMemberOfAnyGroup(anyString(), any())
  }

  test("LDAP group resolution disabled does not grant group admin") {
    val search = mock[LdapAdminGroupSearch]
    val conf = secureConf().set(SERVER_ADMIN_LDAP_ENABLED, false)
    val resolver = new AdminPrivilegeResolver(conf, securityEnabled = true, Some(search))
    assert(!resolver.isAdministrator("ldap-admin"))
    verify(search, never()).isMemberOfAnyGroup(anyString(), any())
  }

  test("empty admin groups does not call LDAP") {
    val search = mock[LdapAdminGroupSearch]
    val conf = secureConf().set(SERVER_ADMIN_GROUPS, Set.empty[String])
    val resolver = new AdminPrivilegeResolver(conf, securityEnabled = true, Some(search))
    assert(!resolver.isAdministrator("ldap-admin"))
    verify(search, never()).isMemberOfAnyGroup(anyString(), any())
  }

  test("LDAP lookup failure never grants admin access") {
    val search = mock[LdapAdminGroupSearch]
    when(search.isMemberOfAnyGroup("ldap-admin", Set("kyuubi-admins")))
      .thenThrow(new LdapAdminGroupSearchException("bind failed"))
    val resolver = new AdminPrivilegeResolver(secureConf(), securityEnabled = true, Some(search))
    assert(!resolver.isAdministrator("ldap-admin"))
  }

  test("user not in configured groups is not administrator") {
    val search = mock[LdapAdminGroupSearch]
    when(search.isMemberOfAnyGroup("plain-user", Set("kyuubi-admins"))).thenReturn(false)
    val resolver = new AdminPrivilegeResolver(secureConf(), securityEnabled = true, Some(search))
    assert(!resolver.isAdministrator("plain-user"))
  }

  test("LDAP decision is cached for the configured TTL") {
    val search = mock[LdapAdminGroupSearch]
    when(search.isMemberOfAnyGroup("ldap-admin", Set("kyuubi-admins"))).thenReturn(true)
    val resolver = new AdminPrivilegeResolver(secureConf(), securityEnabled = true, Some(search))
    assert(resolver.isAdministrator("ldap-admin"))
    assert(resolver.isAdministrator("ldap-admin"))
    verify(search, times(1)).isMemberOfAnyGroup("ldap-admin", Set("kyuubi-admins"))
    assert(resolver.cachedDecision("ldap-admin").contains(true))
  }

  test("failed LDAP lookup is cached as deny so membership cannot flap to grant") {
    val search = mock[LdapAdminGroupSearch]
    when(search.isMemberOfAnyGroup("ldap-admin", Set("kyuubi-admins")))
      .thenThrow(new LdapAdminGroupSearchException("unavailable"))
    val resolver = new AdminPrivilegeResolver(secureConf(), securityEnabled = true, Some(search))
    assert(!resolver.isAdministrator("ldap-admin"))
    assert(!resolver.isAdministrator("ldap-admin"))
    verify(search, times(1)).isMemberOfAnyGroup("ldap-admin", Set("kyuubi-admins"))
    assert(resolver.cachedDecision("ldap-admin").contains(false))
  }

  test("invalidate drops cached LDAP decision") {
    val search = mock[LdapAdminGroupSearch]
    when(search.isMemberOfAnyGroup("ldap-admin", Set("kyuubi-admins")))
      .thenReturn(true)
      .thenReturn(false)
    val resolver = new AdminPrivilegeResolver(secureConf(), securityEnabled = true, Some(search))
    assert(resolver.isAdministrator("ldap-admin"))
    resolver.invalidate("ldap-admin")
    assert(!resolver.isAdministrator("ldap-admin"))
    verify(search, times(2)).isMemberOfAnyGroup("ldap-admin", Set("kyuubi-admins"))
  }

  test("expired cache is refreshed") {
    val search = mock[LdapAdminGroupSearch]
    when(search.isMemberOfAnyGroup("ldap-admin", Set("kyuubi-admins")))
      .thenReturn(true)
      .thenReturn(false)
    val conf = secureConf().set(SERVER_ADMIN_CACHE_TTL, 1L)
    val resolver = new AdminPrivilegeResolver(conf, securityEnabled = true, Some(search))
    assert(resolver.isAdministrator("ldap-admin"))
    Thread.sleep(5)
    assert(!resolver.isAdministrator("ldap-admin"))
    verify(search, times(2)).isMemberOfAnyGroup("ldap-admin", Set("kyuubi-admins"))
  }

  test("resolveAtAuthentication pins the same decision as isAdministrator") {
    val search = mock[LdapAdminGroupSearch]
    when(search.isMemberOfAnyGroup("ldap-admin", Set("kyuubi-admins"))).thenReturn(true)
    val resolver = new AdminPrivilegeResolver(secureConf(), securityEnabled = true, Some(search))
    assert(resolver.resolveAtAuthentication("ldap-admin"))
    assert(resolver.isAdministrator("ldap-admin"))
  }
}
