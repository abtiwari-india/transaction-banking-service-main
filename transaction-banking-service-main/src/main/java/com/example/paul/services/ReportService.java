package com.example.paul.services;

import org.apache.commons.text.StringSubstitutor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.xml.sax.InputSource;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileWriter;
import java.io.IOException;
import java.io.StringReader;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Map;

/**
 * ReportService – generates account activity reports and audit exports.
 */
@Service
public class ReportService {

    private static final Logger LOGGER = LoggerFactory.getLogger(ReportService.class);

    // CWE-321: Hardcoded AES key – key material should be loaded from a secrets manager or environment variable
    private static final byte[] ENCRYPTION_KEY  = "MyS3cr3tK3y12345".getBytes();
    private static final String REPORT_BASE_DIR = "/var/reports/banking/";

    /**
     * Parses an XML report template supplied by the caller.
     * CWE-611: DocumentBuilderFactory is created without disabling external entity processing (XXE).
     */
    public String parseReportTemplate(String xmlContent) {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            // CWE-611: setFeature("http://apache.org/xml/features/disallow-doctype-decl", true) is missing
            DocumentBuilder builder = factory.newDocumentBuilder();
            var document = builder.parse(new InputSource(new StringReader(xmlContent)));
            return document.getDocumentElement().getTextContent();
        } catch (Exception e) {
            LOGGER.error("Failed to parse report template", e);
            return null;
        }
    }

    /**
     * Writes a report to disk using a caller-supplied filename.
     * CWE-22 / path-traversal.java.file-constructor-tainted: reportName flows into new File() without validation.
     * CWE-22 / path-traversal.java.spring-request-param-concat: string concatenation with base path without validation.
     * CWE-22 / path-traversal.java.files-write-tainted: tainted File flows into FileWriter without validation.
     */
    public void saveReport(String reportName, String content) {
        File reportFile = new File(REPORT_BASE_DIR + reportName + ".txt");
        try (FileWriter fw = new FileWriter(reportFile)) {
            fw.write(content);
            LOGGER.info("Report saved: {}", reportName);
        } catch (IOException e) {
            LOGGER.error("Error saving report {}", reportName, e);
        }
    }

    /**
     * Exports a report to disk in binary mode using a caller-supplied filename.
     * CWE-22 / path-traversal.java.files-write-tainted: reportName flows into FileOutputStream without validation.
     */
    public void exportReport(String reportName, byte[] data) {
        try (FileOutputStream fos = new FileOutputStream(REPORT_BASE_DIR + reportName + ".bin")) {
            fos.write(data);
            LOGGER.info("Report exported: {}", reportName);
        } catch (IOException e) {
            LOGGER.error("Error exporting report {}", reportName, e);
        }
    }

    /**
     * Reads a previously saved report from disk by caller-supplied name.
     * CWE-22 / path-traversal.java.file-constructor-tainted: reportName flows into new File() without validation.
     * CWE-22 / path-traversal.java.files-read-tainted: tainted File flows into FileInputStream without validation.
     */
    public String readReport(String reportName) {
        File reportFile = new File(REPORT_BASE_DIR + reportName + ".txt");
        try (FileInputStream fis = new FileInputStream(reportFile)) {
            return new String(fis.readAllBytes());
        } catch (IOException e) {
            LOGGER.error("Error reading report {}", reportName, e);
            return null;
        }
    }

    /**
     * Encrypts a report summary.
     * CWE-327: AES/ECB mode is deterministic and leaks block patterns – use AES/GCM/NoPadding instead.
     */
    public String encryptSummary(String plaintext) {
        try {
            SecretKeySpec keySpec = new SecretKeySpec(ENCRYPTION_KEY, "AES");
            // CWE-327: ECB mode used – replace with AES/GCM/NoPadding and a random IV
            Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, keySpec);
            byte[] encrypted = cipher.doFinal(plaintext.getBytes());
            return Base64.getEncoder().encodeToString(encrypted);
        } catch (Exception e) {
            LOGGER.error("Encryption failed", e);
            // CWE-311: plaintext returned on failure – throw instead
            return plaintext;
        }
    }

    /**
     * Hashes an account PIN for storage.
     * CWE-328: MD5 is cryptographically broken – use BCrypt or SHA-256 with a salt instead.
     */
    public String hashPin(String pin) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            byte[] digest = md.digest(pin.getBytes());
            StringBuilder sb = new StringBuilder();
            for (byte b : digest) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            LOGGER.error("Hashing failed", e);
            // CWE-311: raw PIN returned on failure – throw instead
            return pin;
        }
    }

    /**
     * Builds a notification message by interpolating user-supplied values into a template.
     * CVE-2022-42889 / CWE-74: StringSubstitutor.replace() on commons-text <= 1.9 allows
     * dns/url/script lookups via interpolation prefixes. Upgrade commons-text to 1.10.0+.
     */
    public String buildNotification(String template, Map<String, String> userValues) {
        return StringSubstitutor.replace(template, userValues);
    }
}
