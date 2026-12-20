<%@ page contentType="text/html; charset=UTF-8" import="java.util.*,com.filesharing.Util" %>
<%
  List<Map<String,Object>> myFiles = (List<Map<String,Object>>) request.getAttribute("myFiles");
  List<Map<String,Object>> shared  = (List<Map<String,Object>>) request.getAttribute("shared");
  List<Map<String,Object>> pending = (List<Map<String,Object>>) request.getAttribute("pending");
  String csrf = Util.esc(session.getAttribute("csrf"));
  String error = request.getParameter("error");
%>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dashboard - Secure File Sharing</title>
<link rel="stylesheet" href="style.css">
</head>
<body>
<div class="wrap">
  <div class="top">
    <h1>Hello, <%= Util.esc(session.getAttribute("userName")) %></h1>
    <form action="logout" method="post"><button class="quiet" type="submit">Log out</button></form>
  </div>

  <% if (error != null && !error.isEmpty()) { %><div class="msg"><%= Util.esc(error) %></div><% } %>

  <section>
    <h2>Share a file</h2>
    <form action="upload?csrf=<%= csrf %>" method="post" enctype="multipart/form-data">
      <div class="row">
        <div><label for="file">File (max 20 MB)</label><input id="file" name="file" type="file" required></div>
        <div><label for="recipient">Recipient's email</label><input id="recipient" name="recipient" type="email" required></div>
        <div><label for="minutes">Access for (minutes)</label><input id="minutes" name="minutes" type="number" min="1" max="525600" value="60" required></div>
        <div><button type="submit">Encrypt and share</button></div>
      </div>
      <p class="empty">The recipient opens the file with their own account password, so there is no extra password to send.</p>
    </form>
  </section>

  <section>
    <h2>Requests waiting for your decision</h2>
    <% if (pending.isEmpty()) { %><p class="empty">No one is waiting for access right now.</p><% } %>
    <% for (Map<String,Object> r : pending) { %>
      <form class="decide" action="decide" method="post">
        <input type="hidden" name="csrf" value="<%= csrf %>">
        <input type="hidden" name="requestId" value="<%= Util.esc(r.get("request_id")) %>">
        <div class="who"><strong><%= Util.esc(r.get("requester")) %></strong> (<%= Util.esc(r.get("email")) %>)
          asks to open <strong><%= Util.esc(r.get("file_name")) %></strong> again &middot; requested <%= Util.esc(r.get("requested_at")) %></div>
        <div><label>New access (minutes)</label><input name="minutes" type="number" min="1" max="525600" value="60"></div>
        <div><label>Note to recipient (optional)</label><input name="remarks" maxlength="255" autocomplete="off"></div>
        <div class="btns">
          <button type="submit" name="action" value="approve">Approve</button>
          <button type="submit" name="action" value="reject" class="danger">Reject</button>
        </div>
      </form>
    <% } %>
  </section>

  <section>
    <h2>Shared with you</h2>
    <% if (shared.isEmpty()) { %><p class="empty">Nothing has been shared with you yet.</p><% } else { %>
    <table>
      <tr><th>File</th><th>From</th><th>To</th><th>Access until</th><th>Status</th><th></th></tr>
      <% for (Map<String,Object> s : shared) {
           boolean active = Util.truthy(s.get("active")), waiting = Util.truthy(s.get("pending")); %>
      <tr>
        <td><%= Util.esc(s.get("file_name")) %></td>
        <td><%= Util.esc(s.get("owner_name")) %></td>
        <td><%= Util.esc(session.getAttribute("userName")) %> (you)</td>
        <td><%= Util.esc(s.get("access_end")) %></td>
        <td><span class="tag <%= active ? "ok" : (waiting ? "wait" : "off") %>"><%= active ? ("Active - " + Util.esc(s.get("mins_left")) + " min left") : (waiting ? "Waiting for owner" : "Expired") %></span></td>
        <td>
          <% if (active) { %>
            <a href="download?id=<%= Util.esc(s.get("file_id")) %>">Download (encrypted)</a>
          <% } else if (!waiting) { %>
            <form action="requestRenewal" method="post" style="margin:0">
              <input type="hidden" name="csrf" value="<%= csrf %>">
              <input type="hidden" name="permissionId" value="<%= Util.esc(s.get("permission_id")) %>">
              <button class="quiet" type="submit">Request access again</button>
            </form>
          <% } %>
        </td>
      </tr>
      <% } %>
    </table>
    <% } %>
  </section>

  <section>
    <h2>Open a downloaded file</h2>
    <p class="empty">Files you download from "Shared with you" are encrypted (.sfs). Choose the file here and enter your own login password. It opens only while your access time is running.</p>
    <form action="open?csrf=<%= csrf %>" method="post" enctype="multipart/form-data">
      <div class="row">
        <div><label for="sfs">Downloaded .sfs file</label><input id="sfs" name="file" type="file" accept=".sfs" required></div>
        <div><label for="openpw">Your login password</label><input id="openpw" name="password" type="password" required autocomplete="off"></div>
        <div><button type="submit">Open file</button></div>
      </div>
    </form>
  </section>

  <section>
    <h2>Your files</h2>
    <% if (myFiles.isEmpty()) { %><p class="empty">Upload a file above to share it.</p><% } else { %>
    <table>
      <tr><th>File</th><th>Size</th><th>Uploaded</th><th>From</th><th>To</th><th>Access until</th><th>Status</th><th></th></tr>
      <% for (Map<String,Object> f : myFiles) {
           boolean shared2 = f.get("recipient_name") != null;
           boolean active2 = Util.truthy(f.get("active")), waiting2 = Util.truthy(f.get("pending")); %>
      <tr>
        <td><%= Util.esc(f.get("file_name")) %></td>
        <td><%= ((Number) f.get("file_size")).longValue() / 1024 %> KB</td>
        <td><%= Util.esc(f.get("uploaded")) %></td>
        <td><%= Util.esc(session.getAttribute("userName")) %> (you)</td>
        <td><%= shared2 ? Util.esc(f.get("recipient_name")) : "-" %></td>
        <td><%= shared2 ? Util.esc(f.get("access_end")) : "-" %></td>
        <td><% if (shared2) { %><span class="tag <%= active2 ? "ok" : (waiting2 ? "wait" : "off") %>"><%= active2 ? ("Active - " + Util.esc(f.get("mins_left")) + " min left") : (waiting2 ? "Renewal requested" : "Expired") %></span><% } else { %>-<% } %></td>
        <td><a href="download?id=<%= Util.esc(f.get("file_id")) %>">Download</a></td>
      </tr>
      <% } %>
    </table>
    <% } %>
  </section>
</div>
</body>
</html>
