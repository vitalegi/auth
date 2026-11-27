package it.vitalegi.auth.cognito;

/** Failure of a call to Cognito. {@link #rejected()} means Cognito refused the grant (4xx), otherwise it was unreachable or failed. */
public class CognitoException extends RuntimeException {

    private final int status;
    private final String error;

    public CognitoException(int status, String error, String message) {
        super(message);
        this.status = status;
        this.error = error;
    }

    public CognitoException(String message, Throwable cause) {
        super(message, cause);
        this.status = 0;
        this.error = "unavailable";
    }

    public int status() {
        return status;
    }

    /** OAuth error code, e.g. {@code invalid_grant}. */
    public String error() {
        return error;
    }

    public boolean rejected() {
        return status >= 400 && status < 500;
    }
}
