package com.filesharing;

import java.io.IOException;
import java.net.URLEncoder;
import java.sql.*;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

@WebServlet("/register")
public class RegisterServlet extends HttpServlet {
    protected void doPost(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        String name = Util.param(req, "name");
        String email = Util.param(req, "email").toLowerCase();
        String password = req.getParameter("password") == null ? "" : req.getParameter("password");

        if (name.isEmpty() || !email.matches("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$") || password.length() < 8) {
            resp.sendRedirect("register.html?error=" + URLEncoder.encode(
                    "Enter your name, a valid email, and a password of at least 8 characters.", "UTF-8"));
            return;
        }
        try (Connection c = DBUtil.getConnection();
             PreparedStatement ps = c.prepareStatement(
                     "INSERT INTO users(name, email, password_hash) VALUES(?,?,?)")) {
            ps.setString(1, name);
            ps.setString(2, email);
            ps.setString(3, PasswordUtil.hash(password));
            ps.executeUpdate();
            resp.sendRedirect("index.html?registered=1");
        } catch (SQLIntegrityConstraintViolationException dup) {
            resp.sendRedirect("register.html?error=" + URLEncoder.encode(
                    "That email is already registered. Log in instead.", "UTF-8"));
        } catch (SQLException e) {
            throw new ServletException(e);
        }
    }
}
