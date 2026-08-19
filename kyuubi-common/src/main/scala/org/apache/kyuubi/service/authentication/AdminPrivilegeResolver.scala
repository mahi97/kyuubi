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

import java.util.concurrent.ConcurrentHashMap

import com.google.common.annotations.VisibleForTesting

import org.apache.kyuubi.{Logging, Utils}
import org.apache.kyuubi.config.KyuubiConf
import org.apache.kyuubi.config.KyuubiConf._
import org.apache.kyuubi.service.ServiceUtils
import org.apache.kyuubi.service.authentication.ldap.LdapAdminGroupSearch
import org.apache.kyuubi.service.authentication.ldap.LdapAdminGroupSearchException

/**
 * Resolves whether a user is a Kyuubi super administrator.
 *
 * Decision sources, evaluated in order:
 *  1. When authentication is NONE, every user is an administrator (legacy).
 *  2. The process owner ([[Utils.currentUser]]) is always an administrator.
 *  3. Explicit usernames from [[KyuubiConf.SERVER_ADMINISTRATORS]] and
 *     [[KyuubiConf.SERVER_ADMIN_USERS]] (union).
 *  4. LDAP group membership, only when [[KyuubiConf.SERVER_ADMIN_LDAP_ENABLED]]
 *     is true and [[KyuubiConf.SERVER_ADMIN_GROUPS]] is non-empty.
 *
 * LDAP errors never grant admin access. Successful and fail-closed decisions
 * from LDAP are cached per username for [[KyuubiConf.SERVER_ADMIN_CACHE_TTL]]
 * on this process only. Explicit username matches skip the cache so they
 * cannot flap with LDAP.
 *
 * The cache is not shared across HA instances. Each instance applies the same
 * rules against the same configs and LDAP directory, so results converge.
 */
class AdminPrivilegeResolver(
    conf: KyuubiConf,
    val securityEnabled: Boolean,
    ldapSearchOpt: Option[LdapAdminGroupSearch] = None) extends Logging {

  private val explicitAdmins: Set[String] =
    conf.get(SERVER_ADMINISTRATORS) ++ conf.get(SERVER_ADMIN_USERS) + Utils.currentUser

  private val adminGroups: Set[String] = conf.get(SERVER_ADMIN_GROUPS)
  private val ldapEnabled: Boolean = conf.get(SERVER_ADMIN_LDAP_ENABLED)
  private val cacheTtlMs: Long = math.max(0L, conf.get(SERVER_ADMIN_CACHE_TTL))

  private val ldapSearch: Option[LdapAdminGroupSearch] =
    if (ldapEnabled && adminGroups.nonEmpty) {
      ldapSearchOpt.orElse(Some(new LdapAdminGroupSearch(conf)))
    } else {
      None
    }

  private val cache = new ConcurrentHashMap[String, AdminDecision]()

  /**
   * Resolve administrator status for `userName`.
   *
   * This is the source of truth used by REST authorization. Callers that have
   * an authenticated session should store the result for the session lifetime.
   */
  def isAdministrator(userName: String): Boolean = {
    if (!securityEnabled) {
      return true
    }
    if (userName == null || userName.isEmpty) {
      return false
    }
    if (isExplicitAdmin(userName)) {
      return true
    }
    if (ldapSearch.isEmpty) {
      return false
    }
    cachedOrResolve(userName)
  }

  /**
   * Resolve at authentication time. Always consults the resolver (and cache)
   * so the decision can be pinned on the authenticated session / request.
   */
  def resolveAtAuthentication(userName: String): Boolean = isAdministrator(userName)

  def invalidate(userName: String): Unit = {
    if (userName != null) {
      cache.remove(cacheKey(userName))
    }
  }

  def invalidateAll(): Unit = cache.clear()

  @VisibleForTesting
  private[kyuubi] def cachedDecision(userName: String): Option[Boolean] = {
    Option(cache.get(cacheKey(userName))).filterNot(_.isExpired(now())).map(_.isAdmin)
  }

  private def isExplicitAdmin(userName: String): Boolean = {
    val shortName = ServiceUtils.getShortName(userName)
    explicitAdmins.contains(userName) ||
    (shortName != userName && explicitAdmins.contains(shortName))
  }

  private def cachedOrResolve(userName: String): Boolean = {
    val key = cacheKey(userName)
    val current = now()
    val existing = cache.get(key)
    if (existing != null && !existing.isExpired(current)) {
      return existing.isAdmin
    }
    val decided = resolveFromLdap(userName)
    cache.put(key, AdminDecision(decided, current + cacheTtlMs))
    decided
  }

  private def resolveFromLdap(userName: String): Boolean = {
    try {
      val member = ldapSearch.exists(_.isMemberOfAnyGroup(userName, adminGroups))
      if (member) {
        info(s"Granted administrator privilege to $userName via LDAP group membership")
      }
      member
    } catch {
      case e: LdapAdminGroupSearchException =>
        warn(
          s"LDAP admin group lookup failed for $userName; denying admin access",
          e)
        false
    }
  }

  private def cacheKey(userName: String): String = ServiceUtils.getShortName(userName)

  private def now(): Long = System.currentTimeMillis()
}

private[authentication] case class AdminDecision(isAdmin: Boolean, expireAtMs: Long) {
  def isExpired(nowMs: Long): Boolean = nowMs >= expireAtMs
}

object AdminPrivilegeResolver {

  def apply(conf: KyuubiConf): AdminPrivilegeResolver = {
    new AdminPrivilegeResolver(conf, isSecurityEnabled(conf))
  }

  /**
   * Matches [[org.apache.kyuubi.server.KyuubiRestFrontendService]] security:
   * NONE is unsecured (everyone is admin). Other mechanisms, including LDAP,
   * CUSTOM and KERBEROS, enable administrator checks.
   */
  def isSecurityEnabled(conf: KyuubiConf): Boolean = {
    val authTypes = conf.get(AUTHENTICATION_METHOD).map(AuthTypes.withName)
    AuthUtils.kerberosEnabled(authTypes) ||
    !AuthUtils.effectivePlainAuthType(authTypes).contains(AuthTypes.NONE)
  }
}
