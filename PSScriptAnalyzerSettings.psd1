@{
    # Interactive console scripts: coloured Write-Host output is the UI; helpers are private to each script.
    ExcludeRules = @(
        'PSAvoidUsingWriteHost',
        'PSUseSingularNouns',
        'PSAvoidUsingPositionalParameters',
        'PSUseShouldProcessForStateChangingFunctions',
        # Script parameters are read inside helper functions, which this rule does not follow.
        'PSReviewUnusedParameter'
    )
}
