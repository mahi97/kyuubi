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

import java.util.Collections
import javax.ws.rs._
import javax.ws.rs.core.{MediaType, Response}

import scala.collection.JavaConverters._
import scala.collection.mutable.ListBuffer

import io.swagger.v3.oas.annotations.media.{ArraySchema, Content, Schema}
import io.swagger.v3.oas.annotations.responses.ApiResponse
import io.swagger.v3.oas.annotations.tags.Tag
import org.apache.commons.lang3.StringUtils

import org.apache.kyuubi.{KYUUBI_VERSION, Logging}
import org.apache.kyuubi.client.api.v1.dto._
import org.apache.kyuubi.config.{KyuubiConf, KyuubiReservedKeys}
import org.apache.kyuubi.config.KyuubiConf._
import org.apache.kyuubi.engine.ApplicationManagerInfo
import org.apache.kyuubi.events.KyuubiAdminAuditEvent
import org.apache.kyuubi.ha.HighAvailabilityConf.HA_NAMESPACE
import org.apache.kyuubi.ha.client.{DiscoveryPaths, ServiceNodeInfo}
import org.apache.kyuubi.ha.client.DiscoveryClientProvider.withDiscoveryClient
import org.apache.kyuubi.operation.{KyuubiOperation, OperationHandle}
import org.apache.kyuubi.server.KyuubiServer
import org.apache.kyuubi.server.admin.AdminAuditLogger
import org.apache.kyuubi.server.api.{ApiRequestContext, ApiUtils}
import org.apache.kyuubi.session.{KyuubiSession, KyuubiSessionManager, SessionHandle}

@Tag(name = "Admin")
@Produces(Array(MediaType.APPLICATION_JSON))
private[v1] class AdminResource extends ApiRequestContext with Logging {

  @ApiResponse(
    responseCode = "200",
    content = Array(new Content(mediaType = MediaType.APPLICATION_JSON)),
    description = "refresh the Kyuubi server hadoop conf, note that, " +
      "it only takes affect for frontend services now")
  @POST
  @Path("refresh/hadoop_conf")
  def refreshFrontendHadoopConf(): Response = {
    val userName = requireAdministrator(
      "REFRESH_HADOOP_CONF",
      "SERVER",
      u => s"$u is not allowed to refresh the Kyuubi server hadoop conf")
    info(s"Reloading the Kyuubi server hadoop conf")
    KyuubiServer.reloadHadoopConf()
    auditSuccess(userName, "REFRESH_HADOOP_CONF", "SERVER")
    Response.ok(s"Refresh the hadoop conf for ${fe.connectionUrl} successfully.").build()
  }

  @ApiResponse(
    responseCode = "200",
    content = Array(new Content(mediaType = MediaType.APPLICATION_JSON)),
    description = "refresh the user defaults configs")
  @POST
  @Path("refresh/user_defaults_conf")
  def refreshUserDefaultsConf(): Response = {
    val userName = requireAdministrator(
      "REFRESH_USER_DEFAULTS_CONF",
      "SERVER",
      u => s"$u is not allowed to refresh the user defaults conf")
    info(s"Reloading user defaults conf")
    KyuubiServer.refreshUserDefaultsConf()
    auditSuccess(userName, "REFRESH_USER_DEFAULTS_CONF", "SERVER")
    Response.ok(s"Refresh the user defaults conf successfully.").build()
  }

  @ApiResponse(
    responseCode = "200",
    content = Array(new Content(mediaType = MediaType.APPLICATION_JSON)),
    description = "refresh the kubernetes configs")
  @POST
  @Path("refresh/kubernetes_conf")
  def refreshKubernetesConf(): Response = {
    val userName = requireAdministrator(
      "REFRESH_KUBERNETES_CONF",
      "SERVER",
      u => s"$u is not allowed to refresh the kubernetes conf")
    info(s"Reloading kubernetes conf")
    KyuubiServer.refreshKubernetesConf()
    auditSuccess(userName, "REFRESH_KUBERNETES_CONF", "SERVER")
    Response.ok(s"Refresh the kubernetes conf successfully.").build()
  }

  @ApiResponse(
    responseCode = "200",
    content = Array(new Content(mediaType = MediaType.APPLICATION_JSON)),
    description = "refresh the unlimited users")
  @POST
  @Path("refresh/unlimited_users")
  def refreshUnlimitedUser(): Response = {
    val userName = requireAdministrator(
      "REFRESH_UNLIMITED_USERS",
      "SERVER",
      u => s"$u is not allowed to refresh the unlimited users")
    info(s"Reloading unlimited users")
    KyuubiServer.refreshUnlimitedUsers()
    auditSuccess(userName, "REFRESH_UNLIMITED_USERS", "SERVER")
    Response.ok(s"Refresh the unlimited users successfully.").build()
  }

  @ApiResponse(
    responseCode = "200",
    content = Array(new Content(mediaType = MediaType.APPLICATION_JSON)),
    description = "refresh the deny users")
  @POST
  @Path("refresh/deny_users")
  def refreshDenyUser(): Response = {
    val userName = requireAdministrator(
      "REFRESH_DENY_USERS",
      "SERVER",
      u => s"$u is not allowed to refresh the deny users")
    info(s"Reloading deny users")
    KyuubiServer.refreshDenyUsers()
    auditSuccess(userName, "REFRESH_DENY_USERS", "SERVER")
    Response.ok(s"Refresh the deny users successfully.").build()
  }

  @ApiResponse(
    responseCode = "200",
    content = Array(new Content(mediaType = MediaType.APPLICATION_JSON)),
    description = "refresh the deny ips")
  @POST
  @Path("refresh/deny_ips")
  def refreshDenyIp(): Response = {
    val userName = requireAdministrator(
      "REFRESH_DENY_IPS",
      "SERVER",
      u => s"$u is not allowed to refresh the deny ips")
    info(s"Reloading deny ips")
    KyuubiServer.refreshDenyIps()
    auditSuccess(userName, "REFRESH_DENY_IPS", "SERVER")
    Response.ok(s"Refresh the deny ips successfully.").build()
  }

  @ApiResponse(
    responseCode = "200",
    content = Array(new Content(
      mediaType = MediaType.APPLICATION_JSON,
      array = new ArraySchema(schema = new Schema(implementation = classOf[SessionData])))),
    description = "get the list of all live sessions")
  @GET
  @Path("sessions")
  def sessions(
      @QueryParam("users") users: String,
      @QueryParam("sessionType") sessionType: String): Seq[SessionData] = {
    val userName = requireAdministrator(
      "LIST_SESSIONS",
      "SESSION",
      u => s"$u is not allowed to list all live sessions")
    var sessions = fe.be.sessionManager.allSessions()
    if (StringUtils.isNoneBlank(sessionType)) {
      sessions = sessions.filter(session =>
        sessionType.equals(session.asInstanceOf[KyuubiSession].sessionType.toString))
    }
    if (StringUtils.isNotBlank(users)) {
      val usersSet = users.split(",").toSet
      sessions = sessions.filter(session => usersSet.contains(session.user))
    }
    val result = sessions.map(session =>
      ApiUtils.sessionData(session.asInstanceOf[KyuubiSession])).toSeq
    auditSuccess(userName, "LIST_SESSIONS", "SESSION", message = s"count=${result.size}")
    result
  }

  @ApiResponse(
    responseCode = "200",
    content = Array(new Content(mediaType = MediaType.APPLICATION_JSON)),
    description = "Close a session")
  @DELETE
  @Path("sessions/{sessionHandle}")
  def closeSession(@PathParam("sessionHandle") sessionHandleStr: String): Response = {
    val userName = requireAdministrator(
      "CLOSE_SESSION",
      "SESSION",
      u => s"$u is not allowed to close the session $sessionHandleStr",
      resourceId = sessionHandleStr)
    val sessionHandle = SessionHandle.fromUUID(sessionHandleStr)
    fe.be.sessionManager.getSessionOption(sessionHandle) match {
      case Some(session) =>
        fe.be.closeSession(sessionHandle)
        auditSuccess(
          userName,
          "CLOSE_SESSION",
          "SESSION",
          resourceId = sessionHandleStr,
          targetOwner = session.user)
        Response.ok(s"Session $sessionHandleStr is closed successfully.").build()
      case None =>
        auditNotFound(
          userName,
          "CLOSE_SESSION",
          "SESSION",
          sessionHandleStr,
          s"Invalid session handle: $sessionHandleStr")
        throw new NotFoundException(s"Invalid session handle: $sessionHandleStr")
    }
  }

  @ApiResponse(
    responseCode = "200",
    content = Array(new Content(
      mediaType = MediaType.APPLICATION_JSON,
      array = new ArraySchema(schema = new Schema(implementation =
        classOf[OperationData])))),
    description =
      "get the list of all active operations")
  @GET
  @Path("operations")
  def listOperations(
      @QueryParam("users") users: String,
      @QueryParam("sessionHandle") sessionHandle: String,
      @QueryParam("sessionType") sessionType: String): Seq[OperationData] = {
    val userName = requireAdministrator(
      "LIST_OPERATIONS",
      "OPERATION",
      u => s"$u is not allowed to list all the operations")
    var operations = fe.be.sessionManager.operationManager.allOperations()
    if (StringUtils.isNotBlank(users)) {
      val usersSet = users.split(",").toSet
      operations = operations.filter(operation => usersSet.contains(operation.getSession.user))
    }
    if (StringUtils.isNotBlank(sessionHandle)) {
      operations = operations.filter(operation =>
        operation.getSession.handle.equals(SessionHandle.fromUUID(sessionHandle)))
    }
    if (StringUtils.isNotBlank(sessionType)) {
      operations = operations.filter(operation =>
        sessionType.equalsIgnoreCase(
          operation.getSession.asInstanceOf[KyuubiSession].sessionType.toString))
    }
    val result = operations
      .map(operation => ApiUtils.operationData(operation.asInstanceOf[KyuubiOperation])).toSeq
    auditSuccess(userName, "LIST_OPERATIONS", "OPERATION", message = s"count=${result.size}")
    result
  }

  @ApiResponse(
    responseCode = "200",
    content = Array(new Content(mediaType = MediaType.APPLICATION_JSON)),
    description = "close an operation")
  @DELETE
  @Path("operations/{operationHandle}")
  def closeOperation(@PathParam("operationHandle") operationHandleStr: String): Response = {
    val userName = requireAdministrator(
      "CLOSE_OPERATION",
      "OPERATION",
      u => s"$u is not allowed to close the operation $operationHandleStr",
      resourceId = operationHandleStr)
    val operationHandle = OperationHandle(operationHandleStr)
    try {
      val operation = fe.be.sessionManager.operationManager.getOperation(operationHandle)
      val targetOwner = operation.getSession.user
      fe.be.closeOperation(operationHandle)
      auditSuccess(
        userName,
        "CLOSE_OPERATION",
        "OPERATION",
        resourceId = operationHandleStr,
        targetOwner = targetOwner)
      Response.ok(s"Operation $operationHandleStr is closed successfully.").build()
    } catch {
      case e: Exception if e.getMessage != null && e.getMessage.contains("Invalid") =>
        auditNotFound(
          userName,
          "CLOSE_OPERATION",
          "OPERATION",
          operationHandleStr,
          s"Invalid operation handle: $operationHandleStr")
        throw new NotFoundException(s"Invalid operation handle: $operationHandleStr")
    }
  }

  @ApiResponse(
    responseCode = "200",
    content = Array(new Content(mediaType = MediaType.APPLICATION_JSON)),
    description = "delete kyuubi engine")
  @DELETE
  @Path("engine")
  def deleteEngine(
      @QueryParam("type") engineType: String,
      @QueryParam("sharelevel") shareLevel: String,
      @QueryParam("subdomain") subdomain: String,
      @QueryParam("proxyUser") kyuubiProxyUser: String,
      @QueryParam("hive.server2.proxy.user") hs2ProxyUser: String,
      @QueryParam("kill") @DefaultValue("false") kill: Boolean): Response = {
    val realUser = fe.getRealUser()
    val activeProxyUser = Option(kyuubiProxyUser).getOrElse(hs2ProxyUser)
    val userName = if (fe.isAdministrator(realUser)) {
      Option(activeProxyUser).getOrElse(realUser)
    } else {
      fe.getSessionUser(activeProxyUser)
    }
    if (Option(activeProxyUser).exists(_ != realUser) && !fe.isAdministrator(realUser)) {
      AdminAuditLogger.audit(
        user = realUser,
        action = "DELETE_ENGINE",
        resourceType = "ENGINE",
        targetOwner = activeProxyUser,
        ipAddress = fe.getIpAddress,
        result = KyuubiAdminAuditEvent.DENIED,
        message = s"$realUser is not allowed to manage engines of $activeProxyUser")
    }
    val engine = normalizeEngineInfo(userName, engineType, shareLevel, subdomain, "default")
    val engineSpace = calculateEngineSpace(engine)
    val responseMsgBuilder = new StringBuilder()

    withDiscoveryClient(fe.getConf) { discoveryClient =>
      val engineNodes = discoveryClient.getServiceNodesInfo(engineSpace, silent = true)
      engineNodes.foreach { engineNode =>
        val nodePath = s"$engineSpace/${engineNode.nodeName}"
        val engineRefId = engineNode.engineRefId.orNull
        info(s"Deleting engine node:$nodePath")
        try {
          discoveryClient.delete(nodePath)
          responseMsgBuilder
            .append(s"Engine $engineSpace refId=$engineRefId is deleted successfully.")
        } catch {
          case e: Exception =>
            error(s"Failed to delete engine node:$nodePath", e)
            throw new NotFoundException(s"Failed to delete engine node:$nodePath," +
              s"${e.getMessage}")
        }

        if (kill && engineRefId != null) {
          val appMgrInfo =
            engineNode.attributes.get(KyuubiReservedKeys.KYUUBI_ENGINE_APP_MGR_INFO_KEY)
              .map(ApplicationManagerInfo.deserialize).getOrElse(ApplicationManagerInfo(None))
          val killResponse = fe.be.sessionManager.asInstanceOf[KyuubiSessionManager]
            .applicationManager.killApplication(appMgrInfo, engineRefId)
          responseMsgBuilder
            .append(s"\nKilled engine with $appMgrInfo/$engineRefId: $killResponse")
        }
      }
    }

    val actionName = if (kill) "KILL_ENGINE" else "DELETE_ENGINE"
    auditSuccess(
      realUser,
      actionName,
      "ENGINE",
      resourceId = engineSpace,
      targetOwner = userName,
      message = responseMsgBuilder.toString())
    Response.ok(responseMsgBuilder.toString()).build()
  }

  @ApiResponse(
    responseCode = "200",
    content = Array(new Content(mediaType = MediaType.APPLICATION_JSON)),
    description = "list kyuubi engines")
  @GET
  @Path("engine")
  def listEngines(
      @QueryParam("type") engineType: String,
      @QueryParam("sharelevel") shareLevel: String,
      @QueryParam("subdomain") subdomain: String,
      @QueryParam("proxyUser") kyuubiProxyUser: String,
      @QueryParam("hive.server2.proxy.user") hs2ProxyUser: String,
      @QueryParam("allUsers") @DefaultValue("false") allUsers: Boolean): Seq[Engine] = {
    val realUser = fe.getRealUser()
    val activeProxyUser = Option(kyuubiProxyUser).getOrElse(hs2ProxyUser)
    if (allUsers && !fe.isAdministrator(realUser)) {
      AdminAuditLogger.audit(
        user = realUser,
        action = "LIST_ENGINES",
        resourceType = "ENGINE",
        ipAddress = fe.getIpAddress,
        result = KyuubiAdminAuditEvent.DENIED,
        message = s"$realUser is not allowed to list engines of all users")
      throw new ForbiddenException(
        s"$realUser is not allowed to list engines of all users")
    }
    val userName = if (fe.isAdministrator(realUser)) {
      Option(activeProxyUser).getOrElse(realUser)
    } else {
      fe.getSessionUser(activeProxyUser)
    }
    val engines =
      if (allUsers && fe.isAdministrator(realUser)) {
        listEnginesForAllUsers(engineType, shareLevel, subdomain)
      } else {
        val engine = normalizeEngineInfo(userName, engineType, shareLevel, subdomain, "")
        val engineSpace = calculateEngineSpace(engine)
        listEngineNodes(engine, engineSpace, subdomain).map(node =>
          toEngine(engine, engine.getUser, node))
      }
    auditSuccess(
      realUser,
      "LIST_ENGINES",
      "ENGINE",
      targetOwner = if (allUsers) "*" else userName,
      message = s"count=${engines.size}")
    engines
  }

  @ApiResponse(
    responseCode = "200",
    content = Array(
      new Content(
        mediaType = MediaType.APPLICATION_JSON,
        array = new ArraySchema(schema = new Schema(implementation =
          classOf[OperationData])))),
    description = "list all live kyuubi servers")
  @GET
  @Path("server")
  def listServers(): Seq[ServerData] = {
    val userName = requireAdministrator(
      "LIST_SERVERS",
      "SERVER",
      u => s"$u is not allowed to list all live kyuubi servers")
    val kyuubiConf = fe.getConf
    val servers = ListBuffer[ServerData]()
    val serverSpec = DiscoveryPaths.makePath(null, kyuubiConf.get(HA_NAMESPACE))
    withDiscoveryClient(kyuubiConf) { discoveryClient =>
      discoveryClient.getServiceNodesInfo(serverSpec).map(nodeInfo => {
        servers += ApiUtils.serverData(nodeInfo)
      })
    }
    val result = servers.toSeq
    auditSuccess(userName, "LIST_SERVERS", "SERVER", message = s"count=${result.size}")
    result
  }

  private def normalizeEngineInfo(
      userName: String,
      engineType: String,
      shareLevel: String,
      subdomain: String,
      subdomainDefault: String): Engine = {
    // use default value from kyuubi conf when param is not provided
    val clonedConf: KyuubiConf = fe.getConf.clone
    Option(engineType).foreach(clonedConf.set(ENGINE_TYPE, _))
    Option(subdomain).filter(_.nonEmpty)
      .foreach(_ => clonedConf.set(ENGINE_SHARE_LEVEL_SUBDOMAIN, Option(subdomain)))
    Option(shareLevel).filter(_.nonEmpty).foreach(clonedConf.set(ENGINE_SHARE_LEVEL, _))

    val serverSpace = clonedConf.get(HA_NAMESPACE)
    val normalizedEngineType = clonedConf.get(ENGINE_TYPE)
    val engineSubdomain = clonedConf.get(ENGINE_SHARE_LEVEL_SUBDOMAIN).getOrElse(subdomainDefault)
    val engineShareLevel = clonedConf.get(ENGINE_SHARE_LEVEL)

    new Engine(
      KYUUBI_VERSION,
      userName,
      normalizedEngineType,
      engineShareLevel,
      engineSubdomain,
      null,
      serverSpace,
      Collections.emptyMap())
  }

  private def calculateEngineSpace(engine: Engine): String = {
    val userOrGroup = engine.getSharelevel match {
      case "GROUP" =>
        fe.sessionManager.groupProvider.primaryGroup(engine.getUser, fe.getConf.getAll.asJava)
      case _ => engine.getUser
    }

    val engineSpace =
      s"${engine.getNamespace}_${engine.getVersion}_${engine.getSharelevel}_${engine.getEngineType}"
    DiscoveryPaths.makePath(engineSpace, userOrGroup, engine.getSubdomain)
  }

  @ApiResponse(
    responseCode = "200",
    content = Array(new Content(
      mediaType = MediaType.APPLICATION_JSON,
      schema = new Schema(implementation = classOf[Count]))),
    description = "get the batch count")
  @GET
  @Path("batch/count")
  def countBatch(
      @QueryParam("batchType") @DefaultValue("SPARK") batchType: String,
      @QueryParam("batchUser") batchUser: String,
      @QueryParam("batchState") batchState: String): Count = {
    val userName = requireAdministrator(
      "COUNT_BATCH",
      "BATCH",
      u => s"$u is not allowed to count the batches")
    val batchCount = fe.batchService
      .map(_.countBatch(batchType, Option(batchUser), Option(batchState)))
      .getOrElse(0)
    auditSuccess(userName, "COUNT_BATCH", "BATCH", message = s"count=$batchCount")
    new Count(batchCount)
  }

  private def listEnginesForAllUsers(
      engineType: String,
      shareLevel: String,
      subdomain: String): Seq[Engine] = {
    val template = normalizeEngineInfo("placeholder", engineType, shareLevel, subdomain, "")
    val rootSpace = DiscoveryPaths.makePath(
      null,
      s"${template.getNamespace}_${template.getVersion}_" +
        s"${template.getSharelevel}_${template.getEngineType}")
    val engines = ListBuffer[Engine]()
    try {
      withDiscoveryClient(fe.getConf) { discoveryClient =>
        if (discoveryClient.pathNonExists(rootSpace)) {
          warn(s"Path $rootSpace does not exist while listing engines for all users")
        } else {
          discoveryClient.getChildren(rootSpace).foreach { userOrGroup =>
            val userEngine = new Engine(
              template.getVersion,
              userOrGroup,
              template.getEngineType,
              template.getSharelevel,
              template.getSubdomain,
              null,
              template.getNamespace,
              Collections.emptyMap())
            engines ++= listEngineNodes(
              userEngine,
              calculateEngineSpace(userEngine),
              subdomain).map(node => toEngine(userEngine, userOrGroup, node))
          }
        }
      }
    } catch {
      case e: Exception =>
        warn(s"Failed to list engines for all users under $rootSpace", e)
    }
    engines.toSeq
  }

  private def listEngineNodes(
      engine: Engine,
      engineSpace: String,
      subdomain: String): Seq[ServiceNodeInfo] = {
    val engineNodes = ListBuffer[ServiceNodeInfo]()
    withDiscoveryClient(fe.getConf) { discoveryClient =>
      Option(subdomain).filter(_.nonEmpty) match {
        case Some(_) =>
          info(s"Listing engine nodes under $engineSpace")
          engineNodes ++= discoveryClient.getServiceNodesInfo(engineSpace)
        case None if discoveryClient.pathNonExists(engineSpace) =>
          warn(s"Path $engineSpace does not exist. user: ${engine.getUser}, " +
            s"engine type: ${engine.getEngineType}, share level: ${engine.getSharelevel}, " +
            s"subdomain: $subdomain")
        case None =>
          discoveryClient.getChildren(engineSpace).foreach { child =>
            info(s"Listing engine nodes under $engineSpace/$child")
            engineNodes ++= discoveryClient.getServiceNodesInfo(s"$engineSpace/$child")
          }
      }
    }
    engineNodes.toSeq
  }

  private def toEngine(engine: Engine, user: String, node: ServiceNodeInfo): Engine = {
    new Engine(
      engine.getVersion,
      user,
      engine.getEngineType,
      engine.getSharelevel,
      node.namespace.split("/").last,
      node.instance,
      node.namespace,
      node.attributes.asJava)
  }

  /**
   * Authorize using the authenticated real user. Proxy usernames never
   * grant administrator access.
   */
  private def requireAdministrator(
      action: String,
      resourceType: String,
      deniedMessage: String => String,
      resourceId: String = "",
      targetOwner: String = ""): String = {
    val userName = fe.getRealUser()
    val ipAddress = fe.getIpAddress
    info(s"Received $action request from $userName/$ipAddress")
    if (!fe.isAdministrator(userName)) {
      AdminAuditLogger.audit(
        user = userName,
        action = action,
        resourceType = resourceType,
        resourceId = resourceId,
        targetOwner = targetOwner,
        ipAddress = ipAddress,
        result = KyuubiAdminAuditEvent.DENIED,
        message = deniedMessage(userName))
      throw new ForbiddenException(deniedMessage(userName))
    }
    userName
  }

  private def auditSuccess(
      userName: String,
      action: String,
      resourceType: String,
      resourceId: String = "",
      targetOwner: String = "",
      message: String = ""): Unit = {
    AdminAuditLogger.audit(
      user = userName,
      action = action,
      resourceType = resourceType,
      resourceId = resourceId,
      targetOwner = targetOwner,
      ipAddress = fe.getIpAddress,
      result = KyuubiAdminAuditEvent.SUCCESS,
      message = message)
  }

  private def auditNotFound(
      userName: String,
      action: String,
      resourceType: String,
      resourceId: String,
      message: String): Unit = {
    AdminAuditLogger.audit(
      user = userName,
      action = action,
      resourceType = resourceType,
      resourceId = resourceId,
      ipAddress = fe.getIpAddress,
      result = KyuubiAdminAuditEvent.NOT_FOUND,
      message = message)
  }

}
