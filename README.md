# Secure File Sharing

A Java web application for uploading, sharing, and downloading files with encryption and access control. Built with Java Servlets, JSP, JDBC, and MySQL, and deployed on Apache Tomcat.

## Features

- User registration and login with hashed passwords
- Encrypted file upload and download
- Share decisions: owners approve or reject access requests
- Lock and unlock files
- Revoke access for users
- Renewal requests for expired access
- Dashboard for viewing files and requests
- CSRF protection and authentication filter

## Security Design

- **File encryption:** AES-256-GCM. Each file gets its own random key.
- **Key wrapping:** each file key is encrypted with a master key before being stored in MySQL.
- **Master key:** read from the `FILESHARE_MASTER_KEY` environment variable. It is not stored in the code.
- **Storage:** encrypted files are kept outside the web folder, so they can't be opened by URL.
- **Output escaping:** user input is escaped before it appears in HTML, to prevent XSS.

## Technologies

- Java (Servlets, JSP)
- JDBC
- MySQL 8.0
- Apache Tomcat 11
- Eclipse IDE (Maven-style project layout)

## Project Structure

```
src/main/java/com/filesharing/   Servlets, filters, and utilities
src/main/webapp/                 JSP and HTML pages, CSS
src/main/webapp/WEB-INF/         web.xml and MySQL connector
```

## Setup

### 1. Create the database

Create a database named `filesharing` (or the name used in `DBUtil.java`) and its tables in MySQL. The table definitions are not included in this repository yet.

### 2. Set the master key

Generate a random 32-byte key and save it as an environment variable named `FILESHARE_MASTER_KEY`:

```
setx FILESHARE_MASTER_KEY "your-base64-key-here"
```

Restart Eclipse and Tomcat after setting it. Use a different key on each machine that shares a database.

### 3. Configure the database connection

Open `DBUtil.java` and replace `YOUR_PASSWORD` with your MySQL root password. Do not commit your real password.

### 4. Run

1. Import the project into Eclipse (**File > Import > Existing Projects into Workspace**).
2. Add the Tomcat server and deploy the project.
3. Open `http://localhost:8080/SecureFileSharing/`.

## Notes

- Files encrypted with one master key cannot be decrypted with another.
- This is a student project. It is not audited for production use.

## Author

Diksha Kotibhaskar
Shravani Kulkarni
Karuna Kalel
Shrushtee Sirsat
