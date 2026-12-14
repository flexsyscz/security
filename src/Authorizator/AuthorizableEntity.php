<?php declare(strict_types=1);

namespace Flexsyscz\Security\Authorizator;

use Flexsyscz\Security\User\LoggedUser;


/**
 * Entity which decides itself whether the logged user may access it, see EntityAuthorizator.
 */
interface AuthorizableEntity
{
	function onAuthorize(LoggedUser $user): bool;
}
