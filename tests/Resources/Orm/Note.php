<?php declare(strict_types=1);

namespace Tests\Resources\Orm;

use Flexsyscz\Security\Authorizator\AuthorizableEntity;
use Flexsyscz\Security\User\LoggedUser;
use Nextras\Orm\Entity\Entity;


/**
 * Entity authorized by the interface: only its owner may access it.
 * @property int $id {primary}
 * @property int $ownerId
 */
final class Note extends Entity implements AuthorizableEntity
{
	public function onAuthorize(LoggedUser $user): bool
	{
		return $user->getId() === $this->ownerId;
	}
}
