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

package org.apache.kyuubi.service.authentication.ldap

import com.unboundid.ldap.sdk.Entry

import org.apache.kyuubi.config.KyuubiConf
import org.apache.kyuubi.config.KyuubiConf._
import org.apache.kyuubi.service.authentication.{AdminPrivilegeResolver, WithLdapServer}

class LdapAdminGroupSearchSuite extends WithLdapServer {

  override protected val ldapBaseDn: Array[String] = Array("dc=example,dc=com")

  override def beforeAll(): Unit = {
    super.beforeAll()
    ldapServer.add(new Entry(
      "dn: dc=example,dc=com",
      "dc: example",
      "objectClass: top",
      "objectClass: domain"))
    applyLDIF("ldap/example.com.ldif")
  }

  private def baseConf(): KyuubiConf = {
    KyuubiConf(false)
      .set(AUTHENTICATION_METHOD, Seq("LDAP"))
      .set(AUTHENTICATION_LDAP_URL, ldapUrl)
      .set(AUTHENTICATION_LDAP_BASE_DN, "dc=example,dc=com")
      .set(AUTHENTICATION_LDAP_USER_DN_PATTERN, "uid=%s,ou=People,dc=example,dc=com")
      .set(AUTHENTICATION_LDAP_GROUP_DN_PATTERN, "uid=%s,ou=Groups,dc=example,dc=com")
      .set(AUTHENTICATION_LDAP_BIND_USER, "uid=user1,ou=People,dc=example,dc=com")
      .set(AUTHENTICATION_LDAP_BIND_PASSWORD, "user1")
      .set(AUTHENTICATION_LDAP_GUID_KEY, "uid")
      .set(SERVER_ADMIN_LDAP_ENABLED, true)
      .set(SERVER_ADMIN_LDAP_GROUP_SEARCH_BASE, "ou=Groups,dc=example,dc=com")
      .set(SERVER_ADMIN_CACHE_TTL, 60000L)
  }

  test("groupOfNames + member schema grants membership") {
    val conf = baseConf()
      .set(SERVER_ADMIN_GROUPS, Set("group1"))
      .set(SERVER_ADMIN_LDAP_GROUP_CLASS_KEY, "groupOfNames")
      .set(SERVER_ADMIN_LDAP_GROUP_MEMBERSHIP_KEY, "member")
    val search = new LdapAdminGroupSearch(conf)
    assert(search.isMemberOfAnyGroup("user1", Set("group1")))
    assert(!search.isMemberOfAnyGroup("user2", Set("group1")))
  }

  test("groupOfUniqueNames + uniqueMember schema") {
    val conf = baseConf()
      .set(AUTHENTICATION_LDAP_USER_DN_PATTERN, "cn=%s,ou=People,dc=example,dc=com")
      .set(AUTHENTICATION_LDAP_GUID_KEY, "cn")
      .set(SERVER_ADMIN_GROUPS, Set("group4"))
      .set(SERVER_ADMIN_LDAP_GROUP_CLASS_KEY, "groupOfUniqueNames")
      .set(SERVER_ADMIN_LDAP_GROUP_MEMBERSHIP_KEY, "uniqueMember")
    val search = new LdapAdminGroupSearch(conf)
    assert(search.isMemberOfAnyGroup("user4", Set("group4")))
    assert(!search.isMemberOfAnyGroup("user1", Set("group4")))
  }

  test("wrong group class does not match members") {
    val conf = baseConf()
      .set(SERVER_ADMIN_GROUPS, Set("group1"))
      .set(SERVER_ADMIN_LDAP_GROUP_CLASS_KEY, "posixGroup")
      .set(SERVER_ADMIN_LDAP_GROUP_MEMBERSHIP_KEY, "memberUid")
    val search = new LdapAdminGroupSearch(conf)
    assert(!search.isMemberOfAnyGroup("user1", Set("group1")))
  }

  test("missing LDAP URL fails closed") {
    val conf = baseConf().unset(AUTHENTICATION_LDAP_URL.key)
    val search = new LdapAdminGroupSearch(conf)
    intercept[LdapAdminGroupSearchException] {
      search.isMemberOfAnyGroup("user1", Set("group1"))
    }
  }

  test("missing bind credentials fails closed") {
    val conf = baseConf()
      .unset(AUTHENTICATION_LDAP_BIND_USER.key)
      .unset(AUTHENTICATION_LDAP_BIND_PASSWORD.key)
    val search = new LdapAdminGroupSearch(conf)
    intercept[LdapAdminGroupSearchException] {
      search.isMemberOfAnyGroup("user1", Set("group1"))
    }
  }

  test("wrong bind password fails closed") {
    val conf = baseConf().set(AUTHENTICATION_LDAP_BIND_PASSWORD, "not-the-password")
    val search = new LdapAdminGroupSearch(conf)
    intercept[LdapAdminGroupSearchException] {
      search.isMemberOfAnyGroup("user1", Set("group1"))
    }
  }

  test("unreachable LDAP URL fails closed") {
    val conf = baseConf().set(AUTHENTICATION_LDAP_URL, "ldap://127.0.0.1:1")
    val search = new LdapAdminGroupSearch(conf)
    intercept[LdapAdminGroupSearchException] {
      search.isMemberOfAnyGroup("user1", Set("group1"))
    }
  }

  test("resolver combines explicit users and LDAP groups") {
    val conf = baseConf()
      .set(SERVER_ADMINISTRATORS, Set("explicit-admin"))
      .set(SERVER_ADMIN_USERS, Set("admin-users-name"))
      .set(SERVER_ADMIN_GROUPS, Set("group1"))
      .set(SERVER_ADMIN_LDAP_GROUP_CLASS_KEY, "groupOfNames")
      .set(SERVER_ADMIN_LDAP_GROUP_MEMBERSHIP_KEY, "member")
    val resolver = AdminPrivilegeResolver(conf)
    assert(resolver.isAdministrator("explicit-admin"))
    assert(resolver.isAdministrator("admin-users-name"))
    assert(resolver.isAdministrator("user1"))
    assert(!resolver.isAdministrator("user2"))
  }

  test("resolver fail-closed when LDAP is down does not grant group admin") {
    val conf = baseConf()
      .set(AUTHENTICATION_LDAP_URL, "ldap://127.0.0.1:1")
      .set(SERVER_ADMINISTRATORS, Set("explicit-admin"))
      .set(SERVER_ADMIN_GROUPS, Set("group1"))
    val resolver = AdminPrivilegeResolver(conf)
    assert(resolver.isAdministrator("explicit-admin"))
    assert(!resolver.isAdministrator("user1"))
  }

  test("resolver with LDAP disabled ignores group membership") {
    val conf = baseConf()
      .set(SERVER_ADMIN_LDAP_ENABLED, false)
      .set(SERVER_ADMINISTRATORS, Set("explicit-admin"))
      .set(SERVER_ADMIN_GROUPS, Set("group1"))
    val resolver = AdminPrivilegeResolver(conf)
    assert(resolver.isAdministrator("explicit-admin"))
    assert(!resolver.isAdministrator("user1"))
  }
}
