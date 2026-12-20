package com.filesharing;

import java.io.IOException;
import java.sql.*;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

/** Loads everything the dashboard page shows for the logged-in user. */
@WebServlet("/dashboard")
public class DashboardServlet extends HttpServlet {
    private static final String FMT = "'%d %b %Y, %H:%i'";

    protected void doGet(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        int uid = (Integer) req.getSession().getAttribute("userId");
        try (Connection c = DBUtil.getConnection()) {
            // 1. Files I own
            try (PreparedStatement ps = c.prepareStatement(
                    "SELECT f.file_id, f.file_name, f.file_size, DATE_FORMAT(f.upload_date," + FMT + ") AS uploaded, "
                    + "u.name AS recipient_name, "
                    + "DATE_FORMAT(p.access_end," + FMT + ") AS access_end, "
                    + "(p.status='ACTIVE' AND p.access_end > NOW()) AS active, "
                    + "CEIL(TIMESTAMPDIFF(SECOND, NOW(), p.access_end) / 60) AS mins_left, "
                    + "EXISTS(SELECT 1 FROM renewal_request r WHERE r.permission_id=p.permission_id "
                    + "       AND r.status='PENDING') AS pending "
                    + "FROM files f LEFT JOIN access_permission p ON p.file_id=f.file_id "
                    + "LEFT JOIN users u ON u.user_id=p.user_id "
                    + "WHERE f.owner_id=? AND f.status='ACTIVE' ORDER BY f.upload_date DESC")) {
                ps.setInt(1, uid);
                req.setAttribute("myFiles", Util.rows(ps.executeQuery()));
            }
            // 2. Files shared with me
            try (PreparedStatement ps = c.prepareStatement(
                    "SELECT p.permission_id, f.file_id, f.file_name, u.name AS owner_name, "
                    + "DATE_FORMAT(p.access_end," + FMT + ") AS access_end, "
                    + "(p.status='ACTIVE' AND p.access_end > NOW()) AS active, "
                    + "CEIL(TIMESTAMPDIFF(SECOND, NOW(), p.access_end) / 60) AS mins_left, "
                    + "EXISTS(SELECT 1 FROM renewal_request r WHERE r.permission_id=p.permission_id "
                    + "       AND r.status='PENDING') AS pending "
                    + "FROM access_permission p JOIN files f ON f.file_id=p.file_id "
                    + "JOIN users u ON u.user_id=f.owner_id "
                    + "WHERE p.user_id=? AND f.status='ACTIVE' ORDER BY p.access_end DESC")) {
                ps.setInt(1, uid);
                req.setAttribute("shared", Util.rows(ps.executeQuery()));
            }
            // 3. Renewal requests waiting for my decision (only for files I own)
            try (PreparedStatement ps = c.prepareStatement(
                    "SELECT r.request_id, f.file_name, u.name AS requester, u.email, "
                    + "DATE_FORMAT(r.requested_at," + FMT + ") AS requested_at "
                    + "FROM renewal_request r JOIN access_permission p ON p.permission_id=r.permission_id "
                    + "JOIN files f ON f.file_id=p.file_id JOIN users u ON u.user_id=r.user_id "
                    + "WHERE f.owner_id=? AND r.status='PENDING' ORDER BY r.requested_at")) {
                ps.setInt(1, uid);
                req.setAttribute("pending", Util.rows(ps.executeQuery()));
            }
        } catch (SQLException e) {
            throw new ServletException(e);
        }
        req.getRequestDispatcher("/dashboard.jsp").forward(req, resp);
    }
}
