package com.filesharing;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

/** Single place for the MySQL connection settings. */
public class DBUtil {
    private static final String URL = "jdbc:mysql://localhost:3306/FileMangement"
            + "?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=Asia/Kolkata";
    private static final String USER = "root";
    private static final String PASSWORD = "YOUR_PASSWORD";   

    static {
        try {
            Class.forName("com.mysql.cj.jdbc.Driver");
        } catch (ClassNotFoundException e) {
            throw new RuntimeException("MySQL driver jar missing from WEB-INF/lib", e);
        }
    }

    public static Connection getConnection() throws SQLException {
        return DriverManager.getConnection(URL, USER, PASSWORD);
    }
}
