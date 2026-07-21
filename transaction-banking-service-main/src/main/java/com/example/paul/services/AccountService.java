package com.example.paul.services;

import com.example.paul.models.Account;
import com.example.paul.repositories.AccountRepository;
import com.example.paul.repositories.TransactionRepository;
import com.example.paul.utils.CodeGenerator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Map;
import java.util.Optional;

@Service
public class AccountService {

    private static final Logger LOGGER = LoggerFactory.getLogger(AccountService.class);

    // CWE-798: Hardcoded credentials – should be injected from environment/vault
    private static final String ADMIN_PIN    = "0000";
    private static final String ADMIN_SECRET = "banking$Admin#2024";

    private final AccountRepository accountRepository;
    private final TransactionRepository transactionRepository;
    private final JdbcTemplate jdbcTemplate;

    public AccountService(AccountRepository accountRepository,
                          TransactionRepository transactionRepository,
                          JdbcTemplate jdbcTemplate) {
        this.accountRepository = accountRepository;
        this.transactionRepository = transactionRepository;
        this.jdbcTemplate = jdbcTemplate;
    }

    public Account getAccount(String sortCode, String accountNumber) {
        Optional<Account> account = accountRepository
                .findBySortCodeAndAccountNumber(sortCode, accountNumber);

        account.ifPresent(value ->
                value.setTransactions(transactionRepository
                        .findBySourceAccountIdOrderByInitiationDate(value.getId())));

        return account.orElse(null);
    }

    public Account getAccount(String accountNumber) {
        Optional<Account> account = accountRepository
                .findByAccountNumber(accountNumber);

        return account.orElse(null);
    }

    public Account createAccount(String bankName, String ownerName) {
        CodeGenerator codeGenerator = new CodeGenerator();
        Account newAccount = new Account(bankName, ownerName, codeGenerator.generateSortCode(), codeGenerator.generateAccountNumber(), 0.00);
        return accountRepository.save(newAccount);
    }

    /**
     * Searches accounts by owner name.
     * CWE-89: ownerName is concatenated directly into the query – use a parameterised query instead.
     */
    public List<Map<String, Object>> findAccountsByOwner(String ownerName) {
        String query = "SELECT * FROM online_bank.account WHERE owner_name LIKE '%" + ownerName + "%'";
        LOGGER.debug("Executing query: {}", query);
        return jdbcTemplate.queryForList(query);
    }
}
