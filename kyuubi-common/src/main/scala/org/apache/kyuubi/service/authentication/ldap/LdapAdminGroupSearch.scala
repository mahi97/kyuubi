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

import javax.naming.NamingException
import javax.security.sasl.AuthenticationException

import org.apache.kyuubi.Logging
import org.apache.kyuubi.config.KyuubiConf
import org.apache.kyuubi.config.KyuubiConf._
import org.apache.kyuubi.service.ServiceUtils

/**
 * Resolves LDAP group membership for administrator checks.
 *
 * Failures (bind errors, missing users, naming exceptions, missing URL) are
 * surfaced as [[LdapAdminGroupSearchException]] so callers can fail closed.
 */
class LdapAdminGroupSearch(
    conf: KyuubiConf,
    searchFactory: DirSearchFactory = new LdapSearchFactory)
  extends Logging {

  private val searchConf: KyuubiConf = buildSearchConf(conf)

  /**
   * Returns true only when `user` is a member of at least one of `groups`.
   * Throws [[LdapAdminGroupSearchException]] when the directory cannot be
   * queried reliably.
   */
  @throws[LdapAdminGroupSearchException]
  def isMemberOfAnyGroup(user: String, groups: Set[String]): Boolean = {
    if (user == null || user.isEmpty || groups.isEmpty) {
      return false
    }
    val bindUser = searchConf.get(AUTHENTICATION_LDAP_BIND_USER).orNull
    val bindPassword = searchConf.get(AUTHENTICATION_LDAP_BIND_PASSWORD).orNull
    if (searchConf.get(AUTHENTICATION_LDAP_URL).isEmpty) {
      throw new LdapAdminGroupSearchException(
        s"${AUTHENTICATION_LDAP_URL.key} is required for admin LDAP group resolution")
    }
    if (bindUser == null || bindPassword == null) {
      throw new LdapAdminGroupSearchException(
        s"${AUTHENTICATION_LDAP_BIND_USER.key} and " +
          s"${AUTHENTICATION_LDAP_BIND_PASSWORD.key} are required for admin " +
          "LDAP group resolution")
    }

    var search: DirSearch = null
    try {
      search = searchFactory.getInstance(searchConf, bindUser, bindPassword)
      val userName = LdapUtils.getUserName(user)
      if (searchConf.get(AUTHENTICATION_LDAP_USER_MEMBERSHIP_KEY).isDefined) {
        isMemberByUserMembership(search, userName, groups)
      } else {
        isMemberByGroupMembership(search, userName, groups)
      }
    } catch {
      case e: LdapAdminGroupSearchException => throw e
      case e: AuthenticationException =>
        throw new LdapAdminGroupSearchException(
          s"Failed to bind to LDAP for admin group lookup: ${e.getMessage}",
          e)
      case e: NamingException =>
        throw new LdapAdminGroupSearchException(
          s"LDAP naming error while resolving admin groups for $user: ${e.getMessage}",
          e)
    } finally {
      ServiceUtils.cleanup(logger, search)
    }
  }

  @throws[NamingException]
  @throws[LdapAdminGroupSearchException]
  private def isMemberByGroupMembership(
      search: DirSearch,
      userName: String,
      groups: Set[String]): Boolean = {
    val userDn = search.findUserDn(userName)
    if (userDn == null) {
      debug(s"No LDAP user DN found for $userName during admin group lookup")
      return false
    }
    val memberOf = Option(search.findGroupsForUser(userDn)).getOrElse(Array.empty)
    debug(s"Admin group lookup for $userDn returned: ${memberOf.mkString(",")}")
    memberOf.exists(groupDn => matchesConfiguredGroup(groupDn, groups))
  }

  @throws[NamingException]
  @throws[LdapAdminGroupSearchException]
  private def isMemberByUserMembership(
      search: DirSearch,
      userName: String,
      groups: Set[String]): Boolean = {
    groups.exists { groupId =>
      try {
        val groupDn = search.findGroupDn(groupId)
        groupDn != null && search.isUserMemberOfGroup(userName, groupDn)
      } catch {
        case e: NamingException =>
          debug(s"Cannot resolve admin group $groupId for $userName", e)
          false
      }
    }
  }

  private def matchesConfiguredGroup(groupDn: String, groups: Set[String]): Boolean = {
    if (groupDn == null) {
      return false
    }
    val shortName =
      try {
        LdapUtils.getShortName(groupDn)
      } catch {
        case _: Exception => groupDn
      }
    groups.exists { configured =>
      configured.equalsIgnoreCase(shortName) || configured.equalsIgnoreCase(groupDn)
    }
  }

  private def buildSearchConf(source: KyuubiConf): KyuubiConf = {
    val cloned = source.clone
    cloned.set(
      AUTHENTICATION_LDAP_GROUP_MEMBERSHIP_KEY,
      source.get(SERVER_ADMIN_LDAP_GROUP_MEMBERSHIP_KEY))
    cloned.set(
      AUTHENTICATION_LDAP_GROUP_CLASS_KEY,
      source.get(SERVER_ADMIN_LDAP_GROUP_CLASS_KEY))
    source.get(SERVER_ADMIN_LDAP_USER_MEMBERSHIP_KEY).foreach { key =>
      cloned.set(AUTHENTICATION_LDAP_USER_MEMBERSHIP_KEY, key)
    }
    source.get(SERVER_ADMIN_LDAP_GROUP_SEARCH_BASE).foreach { base =>
      cloned.set(AUTHENTICATION_LDAP_BASE_DN, base)
      val guid = source.get(AUTHENTICATION_LDAP_GUID_KEY)
      cloned.set(AUTHENTICATION_LDAP_GROUP_DN_PATTERN, s"$guid=%s,$base")
    }
    cloned
  }
}

class LdapAdminGroupSearchException(message: String, cause: Throwable = null)
  extends Exception(message, cause)
