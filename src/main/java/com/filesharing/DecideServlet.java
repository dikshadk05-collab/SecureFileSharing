package com.filesharing;

import java.io.IOException;
import java.net.URLEncoder;
import java.sql.*;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

/**
 * Owner approves or rejects a renewal request. Nothing else in the system can extend access.
 * Checks: logged in -> owns this file -> request is still PENDING. (The owner is already logged in, so no password is asked again.)
 */
@WebServlet("/decide")
public class DecideServlet extends HttpServlet {
    protected void doPost(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        int ownerId = (Integer) req.getSession().getAttribute("userId");
        String action = Util.param(req, "action");
        String remarks = Util.param(req, "remarks");
        if (remarks.length() > 255) remarks = remarks.substring(0, 255);
        int requestId, minutes = 0;
        try { requestId = Integer.parseInt(Util.param(req, "requestId")); }
        catch (NumberFormatException e) { resp.sendError(400); return; }
        boolean approve = "approve".equals(action);
        if (!approve && !"reject".equals(action)) { resp.sendError(400); return; }
        if (approve) {
            try { minutes = Integer.parseInt(Util.param(req, "minutes")); } catch (NumberFormatException e) { minutes = 0; }
            if (minutes < 1 || minutes > 525600) { back(resp, "Enter a new access time between 1 and 525600 minutes."); return; }
        }

        try (Connection c = DBUtil.getConnection()) {
            c.setAutoCommit(false);
            int permissionId, fileId;
            // Only the owner of the file behind this request can load it (FOR UPDATE locks the row).
            try (PreparedStatement ps = c.prepareStatement(
                    "SELECT r.permission_id, p.file_id FROM renewal_request r "
                    + "JOIN access_permission p ON p.permission_id=r.permission_id "
                    + "JOIN files f ON f.file_id=p.file_id "
                    + "WHERE r.request_id=? AND r.status='PENDING' AND f.owner_id=? FOR UPDATE")) {
                ps.setInt(1, requestId);
                ps.setInt(2, ownerId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) { c.rollback(); resp.sendError(403, "Not your request, or already decided."); return; }
                    permissionId = rs.getInt(1);
                    fileId = rs.getInt(2);
                }
            }

            if (approve) {
                try (PreparedStatement ps = c.prepareStatement(
                        "UPDATE access_permission SET access_start=NOW(), "
                        + "access_end=DATE_ADD(NOW(), INTERVAL ? MINUTE), status='ACTIVE' WHERE permission_id=?")) {
                    ps.setInt(1, minutes);
                    ps.setInt(2, permissionId);
                    ps.executeUpdate();
                }
                try (PreparedStatement ps = c.prepareStatement(
                        "UPDATE renewal_request r JOIN access_permission p ON p.permission_id=r.permission_id "
                        + "SET r.status='APPROVED', r.decided_at=NOW(), r.approved_access_end=p.access_end, "
                        + "r.owner_remarks=? WHERE r.request_id=?")) {
                    ps.setString(1, remarks);
                    ps.setInt(2, requestId);
                    ps.executeUpdate();
                }
            } else {
                try (PreparedStatement ps = c.prepareStatement(
                        "UPDATE renewal_request SET status='REJECTED', decided_at=NOW(), owner_remarks=? "
                        + "WHERE request_id=?")) {
                    ps.setString(1, remarks);
                    ps.setInt(2, requestId);
                    ps.executeUpdate();
                }
            }
            Util.log(c, ownerId, fileId, approve ? "RENEWAL_APPROVED" : "RENEWAL_REJECTED", req.getRemoteAddr());
            c.commit();
            resp.sendRedirect("dashboard");
        } catch (SQLException e) {
            throw new ServletException(e);
        }
    }

    private void back(HttpServletResponse resp, String msg) throws IOException {
        resp.sendRedirect("dashboard?error=" + URLEncoder.encode(msg, "UTF-8"));
    }
}
