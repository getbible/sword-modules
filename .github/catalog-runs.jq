# GitHub can list an older artifact first, even with a larger artifact ID.
[.[].artifacts[] |
    select(.name == "crosswire-catalog" and .expired == false and
           .workflow_run.head_repository_id == $repo and .workflow_run.head_branch == "main")]
| sort_by(.created_at, .workflow_run.id, .id) | reverse | .[].workflow_run.id
